//! Native async `PackageManager` service managing a cached in-memory [`PackageIndex`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use cargo_lock::{Lockfile, Package, SourceId};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::sync::RwLock;

use crate::state::{InstallGraph, InstallState, PackageIndex, PackageState};

pub const CARGO_LOCK_FILENAME: &str = "Cargo.lock";
pub const CARGO_TOML_FILENAME: &str = "Cargo.toml";
pub const DEFAULT_MAX_LOCKFILE_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_MANIFEST_BYTES: u64 = DEFAULT_MAX_LOCKFILE_BYTES;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

/// Error returned by [`PackageManager`] operations.
#[derive(Debug)]
pub enum PackageManagerError {
    InvalidRoot(PathBuf),
    InvalidLockfilePath(PathBuf),
    LockfileTooLarge {
        path: PathBuf,
        size: u64,
        limit: u64,
    },
    LockfileParse {
        path: PathBuf,
        message: String,
    },
    InvalidManifestPath(PathBuf),
    ManifestTooLarge {
        path: PathBuf,
        size: u64,
        limit: u64,
    },
    ManifestParse {
        path: PathBuf,
        message: String,
    },
    Timeout(Duration),
    Io(std::io::Error),
}

impl fmt::Display for PackageManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRoot(p) => write!(f, "workspace root is not a directory: {}", p.display()),
            Self::InvalidLockfilePath(p) => write!(
                f,
                "lockfile path is invalid or escapes workspace root: {}",
                p.display()
            ),
            Self::InvalidManifestPath(p) => write!(
                f,
                "manifest path is invalid or escapes workspace root: {}",
                p.display()
            ),
            Self::LockfileTooLarge { path, size, limit } => write!(
                f,
                "lockfile {} exceeds maximum size ({size} bytes > {limit} bytes)",
                path.display()
            ),
            Self::ManifestTooLarge { path, size, limit } => write!(
                f,
                "manifest {} exceeds maximum size ({size} bytes > {limit} bytes)",
                path.display()
            ),
            Self::LockfileParse { path, message } => {
                write!(f, "failed to parse lockfile {}: {message}", path.display())
            }
            Self::ManifestParse { path, message } => {
                write!(f, "failed to parse manifest {}: {message}", path.display())
            }
            Self::Timeout(d) => write!(f, "package manager operation timed out after {d:?}"),
            Self::Io(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for PackageManagerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for PackageManagerError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Metadata describing the active package manager agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    pub name: String,
    pub version: String,
}

impl Default for AgentInfo {
    fn default() -> Self {
        Self {
            name: "cordis".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Configuration for [`PackageManager`].
#[derive(Debug, Clone)]
pub struct PackageManagerConfig {
    pub timeout: Duration,
}

impl Default for PackageManagerConfig {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

/// Native async package manager service backed by an in-memory O(1) [`PackageIndex`].
pub struct PackageManager {
    root: PathBuf,
    config: PackageManagerConfig,
    index: RwLock<Arc<PackageIndex>>,
}

impl PackageManager {
    async fn load_index(
        canonical_root: &Path,
        timeout: Duration,
    ) -> Result<PackageIndex, PackageManagerError> {
        let start = tokio::time::Instant::now();
        let member_paths = load_workspace_manifests(canonical_root, timeout)
            .await?
            .unwrap_or_default();
        let remaining = timeout.saturating_sub(start.elapsed());
        let graph = load_cargo_lock_with_manifests(
            canonical_root,
            remaining,
            DEFAULT_MAX_LOCKFILE_BYTES,
            &member_paths,
        )
        .await
        .map_err(|err| match err {
            PackageManagerError::Timeout(_) => PackageManagerError::Timeout(timeout),
            other => other,
        })?;
        Ok(graph.map(PackageIndex::from_graph).unwrap_or_default())
    }

    pub async fn new(
        root: impl AsRef<Path>,
        config: PackageManagerConfig,
    ) -> Result<Self, PackageManagerError> {
        let canonical = canonicalize_root(root.as_ref()).await?;
        let index = Self::load_index(&canonical, config.timeout).await?;
        Ok(Self {
            root: canonical,
            config,
            index: RwLock::new(Arc::new(index)),
        })
    }

    pub async fn reload(&self) -> Result<Arc<PackageIndex>, PackageManagerError> {
        let next = Arc::new(Self::load_index(&self.root, self.config.timeout).await?);
        *self.index.write().await = Arc::clone(&next);
        Ok(next)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config(&self) -> &PackageManagerConfig {
        &self.config
    }

    pub async fn package_index(&self) -> Result<Arc<PackageIndex>, PackageManagerError> {
        Ok(Arc::clone(&*self.index.read().await))
    }

    pub async fn set_state(&self, state: InstallState) {
        *self.index.write().await = Arc::new(PackageIndex::from_state(state));
    }

    pub async fn set_graph(&self, graph: InstallGraph) {
        *self.index.write().await = Arc::new(PackageIndex::from_graph(graph));
    }

    pub async fn invalidate_cache(&self) {
        *self.index.write().await = Arc::new(PackageIndex::default());
    }

    pub async fn agent(&self) -> Result<AgentInfo, PackageManagerError> {
        Ok(AgentInfo::default())
    }
}

// ---------------------------------------------------------------------------
// Shared confined filesystem helpers
// ---------------------------------------------------------------------------

async fn canonicalize_root(root: &Path) -> Result<PathBuf, PackageManagerError> {
    let canonical = tokio::fs::canonicalize(root).await?;
    if !tokio::fs::metadata(&canonical).await?.is_dir() {
        return Err(PackageManagerError::InvalidRoot(root.to_path_buf()));
    }
    Ok(canonical)
}

async fn canonicalize_contained(
    canonical_root: &Path,
    path: &Path,
    invalid: fn(PathBuf) -> PackageManagerError,
) -> Result<Option<PathBuf>, PackageManagerError> {
    let meta = match tokio::fs::symlink_metadata(path).await {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(PackageManagerError::Io(err)),
    };
    let canonical = match tokio::fs::canonicalize(path).await {
        Ok(p) => p,
        Err(_) if meta.file_type().is_symlink() => return Err(invalid(path.to_path_buf())),
        Err(err) => return Err(PackageManagerError::Io(err)),
    };
    if !canonical.starts_with(canonical_root) {
        return Err(invalid(path.to_path_buf()));
    }
    Ok(Some(canonical))
}

async fn read_confined_utf8(
    canonical_root: &Path,
    path: &Path,
    max_bytes: u64,
    is_lock: bool,
) -> Result<Option<String>, PackageManagerError> {
    let invalid = if is_lock {
        PackageManagerError::InvalidLockfilePath
    } else {
        PackageManagerError::InvalidManifestPath
    };
    let too_large = |size| {
        if is_lock {
            PackageManagerError::LockfileTooLarge {
                path: path.to_path_buf(),
                size,
                limit: max_bytes,
            }
        } else {
            PackageManagerError::ManifestTooLarge {
                path: path.to_path_buf(),
                size,
                limit: max_bytes,
            }
        }
    };

    let Some(canonical) = canonicalize_contained(canonical_root, path, invalid).await? else {
        return Ok(None);
    };
    let meta = tokio::fs::metadata(&canonical).await?;
    if !meta.is_file() {
        return Err(invalid(path.to_path_buf()));
    }
    let reported = meta.len();
    if reported > max_bytes {
        return Err(too_large(reported));
    }

    let mut bytes = Vec::with_capacity(usize::try_from(reported).unwrap_or(0));
    tokio::fs::File::open(&canonical)
        .await?
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() as u64 > max_bytes {
        return Err(too_large(bytes.len() as u64));
    }

    String::from_utf8(bytes).map(Some).map_err(|err| {
        let message = format!("invalid UTF-8: {err}");
        if is_lock {
            PackageManagerError::LockfileParse {
                path: path.to_path_buf(),
                message,
            }
        } else {
            PackageManagerError::ManifestParse {
                path: path.to_path_buf(),
                message,
            }
        }
    })
}

async fn exists_or_none(path: &Path) -> Result<bool, PackageManagerError> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(PackageManagerError::Io(err)),
    }
}

async fn run_if_present<T, Fut>(
    workspace_root: &Path,
    filename: &str,
    timeout: Duration,
    f: impl FnOnce(PathBuf, PathBuf) -> Fut,
) -> Result<Option<T>, PackageManagerError>
where
    Fut: std::future::Future<Output = Result<Option<T>, PackageManagerError>>,
{
    let canonical_root = canonicalize_root(workspace_root).await?;
    let target = canonical_root.join(filename);
    if !exists_or_none(&target).await? {
        return Ok(None);
    }
    if timeout.is_zero() {
        return Err(PackageManagerError::Timeout(timeout));
    }
    tokio::time::timeout(timeout, f(canonical_root, target))
        .await
        .map_err(|_| PackageManagerError::Timeout(timeout))?
}

fn normalize_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    if raw.len() > 1 {
        raw.trim_end_matches('/').to_owned()
    } else {
        raw
    }
}

// ---------------------------------------------------------------------------
// Cargo.lock loading & InstallGraph construction
// ---------------------------------------------------------------------------

pub fn lockfile_to_install_graph(lockfile: &Lockfile, workspace_root: &Path) -> InstallGraph {
    lockfile_to_install_graph_with_manifests(lockfile, workspace_root, &BTreeMap::new())
}

pub fn lockfile_to_install_graph_with_manifests(
    lockfile: &Lockfile,
    workspace_root: &Path,
    member_paths: &BTreeMap<String, PathBuf>,
) -> InstallGraph {
    let root_norm = normalize_path(workspace_root);
    let mut pkgs: Vec<&Package> = lockfile.packages.iter().collect();
    if let Some(root) = lockfile.root.as_ref()
        && !pkgs
            .iter()
            .any(|p| p.name == root.name && p.version == root.version && p.source == root.source)
    {
        pkgs.push(root);
    }

    let mut counts: HashMap<(&str, &cargo_lock::Version), usize> =
        HashMap::with_capacity(pkgs.len());
    for pkg in &pkgs {
        *counts.entry((pkg.name.as_str(), &pkg.version)).or_default() += 1;
    }

    let mut state: InstallState = BTreeMap::new();
    let mut root_dependencies = Vec::new();
    let mut exact: HashMap<(&str, &cargo_lock::Version, Option<&SourceId>), String> =
        HashMap::with_capacity(pkgs.len());
    let mut fallback: HashMap<(&str, &cargo_lock::Version), String> =
        HashMap::with_capacity(pkgs.len());
    let mut pkg_locs = Vec::with_capacity(pkgs.len());

    for pkg in pkgs {
        let name = pkg.name.as_str();
        let ver = pkg.version.to_string();
        let local = pkg.source.is_none();
        let dup = counts[&(name, &pkg.version)] > 1;
        let loc = match (local, dup, &pkg.source) {
            (true, _, _) => format!("local/{name}@{ver}"),
            (false, true, Some(src)) => format!("cargo/{name}@{ver}@{src}"),
            (false, true, None) => format!("cargo/{name}@{ver}@"),
            (false, false, _) => format!("cargo/{name}@{ver}"),
        };
        let realpath = if local {
            member_paths
                .get(name)
                .map(|d| normalize_path(d))
                .unwrap_or_else(|| format!("{root_norm}/{name}@{ver}"))
        } else {
            loc.clone()
        };
        let resolution = match (&pkg.source, &pkg.checksum) {
            (Some(s), Some(c)) => format!("{name}@{ver} ({s}#{c})"),
            (Some(s), None) => format!("{name}@{ver} ({s})"),
            (None, Some(c)) => format!("{name}@{ver} (local#{c})"),
            (None, None) => format!("{name}@{ver} (local)"),
        };

        state.insert(
            loc.clone(),
            PackageState {
                name: name.to_owned(),
                version: Some(ver),
                resolution,
                local,
                realpath,
            },
        );
        if local {
            root_dependencies.push(loc.clone());
        }
        exact.insert((name, &pkg.version, pkg.source.as_ref()), loc.clone());
        fallback
            .entry((name, &pkg.version))
            .or_insert_with(|| loc.clone());
        pkg_locs.push((pkg, loc));
    }

    let mut edges = Vec::new();
    for (pkg, parent) in &pkg_locs {
        for dep in &pkg.dependencies {
            let key = (dep.name.as_str(), &dep.version);
            let child = exact
                .get(&(key.0, key.1, dep.source.as_ref()))
                .or_else(|| dep.source.is_none().then(|| fallback.get(&key)).flatten());
            if let Some(child) = child {
                edges.push((parent.clone(), child.clone()));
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

pub async fn load_cargo_lock(
    workspace_root: impl AsRef<Path>,
    timeout: Duration,
) -> Result<Option<InstallGraph>, PackageManagerError> {
    load_cargo_lock_with_limit(workspace_root, timeout, DEFAULT_MAX_LOCKFILE_BYTES).await
}

pub async fn load_cargo_lock_with_limit(
    workspace_root: impl AsRef<Path>,
    timeout: Duration,
    max_bytes: u64,
) -> Result<Option<InstallGraph>, PackageManagerError> {
    load_cargo_lock_with_manifests(workspace_root, timeout, max_bytes, &BTreeMap::new()).await
}

pub async fn load_cargo_lock_with_manifests(
    workspace_root: impl AsRef<Path>,
    timeout: Duration,
    max_bytes: u64,
    member_paths: &BTreeMap<String, PathBuf>,
) -> Result<Option<InstallGraph>, PackageManagerError> {
    run_if_present(
        workspace_root.as_ref(),
        CARGO_LOCK_FILENAME,
        timeout,
        |root, lock_path| async move {
            let Some(raw) = read_confined_utf8(&root, &lock_path, max_bytes, true).await? else {
                return Ok(None);
            };
            let lockfile =
                Lockfile::from_str(&raw).map_err(|err| PackageManagerError::LockfileParse {
                    path: lock_path,
                    message: err.to_string(),
                })?;
            Ok(Some(lockfile_to_install_graph_with_manifests(
                &lockfile,
                &root,
                member_paths,
            )))
        },
    )
    .await
}

// ---------------------------------------------------------------------------
// Workspace Cargo.toml manifest & glob loading (zero regex)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CargoManifest {
    package: Option<PackageSection>,
    workspace: Option<WorkspaceSection>,
}

#[derive(Deserialize)]
struct PackageSection {
    name: String,
}

#[derive(Deserialize)]
struct WorkspaceSection {
    #[serde(default)]
    members: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
}

fn parse_pattern_segments(raw: &str, root: &Path) -> Result<Vec<String>, PackageManagerError> {
    let bad = || PackageManagerError::InvalidManifestPath(root.join(raw));
    if raw.is_empty()
        || raw.contains(['\0', '\\'])
        || Path::new(raw).components().any(|c| {
            matches!(
                c,
                Component::Prefix(_) | Component::RootDir | Component::ParentDir
            )
        })
    {
        return Err(bad());
    }
    let mut segs = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => return Err(bad()),
            s => segs.push(s.to_owned()),
        }
    }
    Ok(segs)
}

/// Generic O(M*N) zero-allocation wildcard matcher supporting a multi-match star element.
fn wildcard_match<T, U>(
    pat: &[T],
    text: &[U],
    is_star: impl Fn(&T) -> bool,
    eq: impl Fn(&T, &U) -> bool,
) -> bool {
    let (mut pi, mut ti, mut star) = (0, 0, None);
    while ti < text.len() {
        if pi < pat.len() && is_star(&pat[pi]) {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < pat.len() && eq(&pat[pi], &text[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, ti));
        } else {
            return false;
        }
    }
    pat[pi..].iter().all(is_star)
}

fn segment_matches(pat: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pat.chars().collect(), text.chars().collect());
    wildcard_match(&p, &t, |&c| c == '*', |&a, &b| a == '?' || a == b)
}

fn is_excluded(cand: &[String], excludes: &[Vec<String>]) -> bool {
    let m = |ex: &[String], c: &[String]| {
        wildcard_match(ex, c, |s| s == "**", |p, t| segment_matches(p, t))
    };
    excludes
        .iter()
        .any(|ex| ex.is_empty() || m(ex, cand) || (1..cand.len()).any(|n| m(ex, &cand[..n])))
}

async fn read_manifest(
    canonical_root: &Path,
    path: &Path,
    max_bytes: u64,
) -> Result<CargoManifest, PackageManagerError> {
    let raw = read_confined_utf8(canonical_root, path, max_bytes, false)
        .await?
        .ok_or_else(|| PackageManagerError::InvalidManifestPath(path.to_path_buf()))?;
    toml::from_str(&raw).map_err(|err| PackageManagerError::ManifestParse {
        path: path.to_path_buf(),
        message: err.to_string(),
    })
}

async fn canonicalize_contained_dir(
    canonical_root: &Path,
    path: &Path,
) -> Result<Option<PathBuf>, PackageManagerError> {
    let Some(dir) = canonicalize_contained(
        canonical_root,
        path,
        PackageManagerError::InvalidManifestPath,
    )
    .await?
    else {
        return Ok(None);
    };
    Ok(tokio::fs::metadata(&dir).await?.is_dir().then_some(dir))
}

async fn list_sorted_entries(dir: &Path) -> Result<Vec<(String, PathBuf)>, PackageManagerError> {
    let mut rd = match tokio::fs::read_dir(dir).await {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(PackageManagerError::Io(err)),
    };
    let mut entries = Vec::new();
    while let Some(e) = rd.next_entry().await? {
        if let Some(name) = e.file_name().to_str() {
            entries.push((name.to_owned(), e.path()));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

async fn expand_member_pattern(
    canonical_root: &Path,
    pattern: &[String],
    excludes: &[Vec<String>],
) -> Result<Vec<(PathBuf, bool)>, PackageManagerError> {
    let is_glob = |s: &str| s.contains(['*', '?']);
    if !pattern.iter().any(|s| is_glob(s)) {
        if is_excluded(pattern, excludes) {
            return Ok(Vec::new());
        }
        let path: PathBuf = pattern
            .iter()
            .fold(canonical_root.to_path_buf(), |p, s| p.join(s));
        let dir = canonicalize_contained_dir(canonical_root, &path)
            .await?
            .ok_or(PackageManagerError::InvalidManifestPath(path))?;
        return Ok(vec![(dir, false)]);
    }

    let mut results = Vec::new();
    let mut worklist = vec![(Vec::new(), canonical_root.to_path_buf(), 0usize)];
    let mut seen = HashSet::new();

    while let Some((rel, curr, idx)) = worklist.pop() {
        if !seen.insert((curr.clone(), idx)) {
            continue;
        }
        if idx == pattern.len() {
            if !is_excluded(&rel, excludes) {
                results.push((curr, true));
            }
            continue;
        }

        let seg = &pattern[idx];
        if seg == "**" || is_glob(seg) {
            let doublestar = seg == "**";
            if doublestar {
                worklist.push((rel.clone(), curr.clone(), idx + 1));
            }
            for (name, child) in list_sorted_entries(&curr).await?.into_iter().rev() {
                if !doublestar && !segment_matches(seg, &name) {
                    continue;
                }
                let mut next = rel.clone();
                next.push(name);
                if !is_excluded(&next, excludes)
                    && let Some(dir) = canonicalize_contained_dir(canonical_root, &child).await?
                {
                    worklist.push((next, dir, if doublestar { idx } else { idx + 1 }));
                }
            }
        } else {
            let mut next = rel;
            next.push(seg.clone());
            if !is_excluded(&next, excludes)
                && let Some(dir) =
                    canonicalize_contained_dir(canonical_root, &curr.join(seg)).await?
            {
                worklist.push((next, dir, idx + 1));
            }
        }
    }

    Ok(results)
}

pub async fn load_workspace_manifests(
    workspace_root: impl AsRef<Path>,
    timeout: Duration,
) -> Result<Option<BTreeMap<String, PathBuf>>, PackageManagerError> {
    load_workspace_manifests_with_limit(workspace_root, timeout, DEFAULT_MAX_MANIFEST_BYTES).await
}

pub async fn load_workspace_manifests_with_limit(
    workspace_root: impl AsRef<Path>,
    timeout: Duration,
    max_bytes: u64,
) -> Result<Option<BTreeMap<String, PathBuf>>, PackageManagerError> {
    run_if_present(
        workspace_root.as_ref(),
        CARGO_TOML_FILENAME,
        timeout,
        |root, root_manifest_path| async move {
            let root_manifest = read_manifest(&root, &root_manifest_path, max_bytes).await?;
            let mut package_dirs = BTreeMap::new();
            if let Some(pkg) = root_manifest.package {
                package_dirs.insert(pkg.name, root.clone());
            }

            if let Some(ws) = root_manifest.workspace {
                let excludes: Vec<_> = ws
                    .exclude
                    .iter()
                    .map(|e| parse_pattern_segments(e, &root))
                    .collect::<Result<_, _>>()?;
                let mut member_dirs = BTreeSet::new();
                for pat in &ws.members {
                    let parsed = parse_pattern_segments(pat, &root)?;
                    member_dirs.extend(expand_member_pattern(&root, &parsed, &excludes).await?);
                }

                let mut visited = HashSet::from([root.clone()]);
                for (dir, from_glob) in member_dirs {
                    if !visited.insert(dir.clone()) {
                        continue;
                    }
                    let manifest_path = dir.join(CARGO_TOML_FILENAME);
                    if !exists_or_none(&manifest_path).await? {
                        if from_glob {
                            continue;
                        }
                        return Err(PackageManagerError::InvalidManifestPath(manifest_path));
                    }
                    if let Some(pkg) = read_manifest(&root, &manifest_path, max_bytes)
                        .await?
                        .package
                    {
                        package_dirs.insert(pkg.name, dir);
                    }
                }
            }

            Ok(Some(package_dirs))
        },
    )
    .await
}

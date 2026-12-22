use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::{
    fmt,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use cargo_lock::{Lockfile, Package};
use serde::{Deserialize, Serialize};
use tokio::{io::AsyncReadExt, sync::RwLock};

use crate::state::{InstallGraph, InstallState, PackageIndex, PackageState};
use PackageManagerError as PmErr;

pub const DEFAULT_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub type Result<T> = std::result::Result<T, PackageManagerError>;

#[derive(Debug)]
pub enum PackageManagerError {
    InvalidRoot(PathBuf),
    InvalidPath(PathBuf),
    TooLarge(PathBuf, u64, u64),
    Parse(PathBuf, String),
    Timeout(Duration),
    Io(std::io::Error),
}

impl fmt::Display for PackageManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRoot(p) => write!(f, "root is not a directory: {}", p.display()),
            Self::InvalidPath(p) => write!(f, "invalid or escaping path: {}", p.display()),
            Self::TooLarge(p, sz, lim) => write!(f, "{} exceeds {lim} bytes ({sz})", p.display()),
            Self::Parse(p, msg) => write!(f, "failed to parse {}: {msg}", p.display()),
            Self::Timeout(d) => write!(f, "timed out after {d:?}"),
            Self::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for PackageManagerError {}
impl From<std::io::Error> for PackageManagerError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    pub name: String,
    pub version: String,
}

impl Default for AgentInfo {
    fn default() -> Self {
        Self {
            name: "cordis".into(),
            version: env!("CARGO_PKG_VERSION").into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PackageManagerConfig {
    pub timeout: Duration,
}

impl Default for PackageManagerConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(600),
        }
    }
}

pub struct PackageManager {
    root: PathBuf,
    config: PackageManagerConfig,
    index: RwLock<Arc<PackageIndex>>,
}

impl PackageManager {
    async fn load_index(root: &Path, timeout: Duration) -> Result<PackageIndex> {
        let has_any = tokio::fs::symlink_metadata(root.join("Cargo.toml"))
            .await
            .is_ok()
            || tokio::fs::symlink_metadata(root.join("Cargo.lock"))
                .await
                .is_ok();
        if !has_any {
            return Ok(PackageIndex::default());
        }
        if timeout.is_zero() {
            return Err(PmErr::Timeout(timeout));
        }
        tokio::time::timeout(timeout, async {
            let members = load_workspace_manifests(root, DEFAULT_MAX_FILE_BYTES)
                .await?
                .unwrap_or_default();
            let graph = load_cargo_lock(root, DEFAULT_MAX_FILE_BYTES, &members).await?;
            Ok(graph.map(PackageIndex::from_graph).unwrap_or_default())
        })
        .await
        .map_err(|_| PmErr::Timeout(timeout))?
    }

    pub async fn new(root: impl AsRef<Path>, config: PackageManagerConfig) -> Result<Self> {
        let root = canonicalize_root(root.as_ref()).await?;
        let index = RwLock::new(Arc::new(Self::load_index(&root, config.timeout).await?));
        Ok(Self {
            root,
            config,
            index,
        })
    }

    pub async fn reload(&self) -> Result<Arc<PackageIndex>> {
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
    pub async fn package_index(&self) -> Result<Arc<PackageIndex>> {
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
    pub async fn agent(&self) -> Result<AgentInfo> {
        Ok(AgentInfo::default())
    }
}

async fn canonicalize_root(root: &Path) -> Result<PathBuf> {
    let c = tokio::fs::canonicalize(root).await?;
    if !tokio::fs::metadata(&c).await?.is_dir() {
        return Err(PmErr::InvalidRoot(root.to_path_buf()));
    }
    Ok(c)
}

async fn canonicalize_contained(
    root: &Path,
    path: &Path,
) -> Result<Option<(PathBuf, std::fs::Metadata)>> {
    let meta = match tokio::fs::symlink_metadata(path).await {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let canonical = match tokio::fs::canonicalize(path).await {
        Ok(p) if p.starts_with(root) => p,
        Ok(_) => return Err(PmErr::InvalidPath(path.to_path_buf())),
        Err(_) if meta.file_type().is_symlink() => {
            return Err(PmErr::InvalidPath(path.to_path_buf()));
        }
        Err(e) => return Err(e.into()),
    };
    Ok(Some((
        canonical.clone(),
        tokio::fs::metadata(&canonical).await?,
    )))
}

async fn read_confined_utf8(root: &Path, path: &Path, max_bytes: u64) -> Result<Option<String>> {
    let Some((canonical, meta)) = canonicalize_contained(root, path).await? else {
        return Ok(None);
    };
    if !meta.is_file() {
        return Err(PmErr::InvalidPath(path.into()));
    }
    let too_large = |sz| PmErr::TooLarge(path.into(), sz, max_bytes);
    if meta.len() > max_bytes {
        return Err(too_large(meta.len()));
    }
    let mut buf = Vec::new();
    tokio::fs::File::open(&canonical)
        .await?
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .await?;
    if buf.len() as u64 > max_bytes {
        return Err(too_large(buf.len() as u64));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| PmErr::Parse(path.into(), e.to_string()))
}

fn norm_path(path: &Path) -> String {
    let s = path.to_string_lossy().replace('\\', "/");
    if s.len() > 1 {
        s.trim_end_matches('/').into()
    } else {
        s
    }
}

pub fn lockfile_to_install_graph(
    lockfile: &Lockfile,
    workspace_root: &Path,
    member_paths: &BTreeMap<String, PathBuf>,
) -> InstallGraph {
    let root_norm = norm_path(workspace_root);
    let mut pkgs: Vec<&Package> = lockfile.packages.iter().collect();
    if let Some(r) = lockfile.root.as_ref().filter(|r| !pkgs.contains(r)) {
        pkgs.push(r);
    }
    let mut counts = HashMap::new();
    for p in &pkgs {
        *counts
            .entry((p.name.as_str(), &p.version))
            .or_insert(0usize) += 1;
    }

    let mut state = BTreeMap::new();
    let (mut roots, mut edges) = (BTreeSet::new(), BTreeSet::new());
    let (mut exact, mut fallback) = (HashMap::new(), HashMap::new());
    for p in &pkgs {
        let (name, ver, local) = (p.name.as_str(), p.version.to_string(), p.source.is_none());
        let src = p.source.as_ref().map(ToString::to_string);
        let label = src.as_deref().unwrap_or("local");
        let loc = match (local, counts[&(name, &p.version)] > 1) {
            (true, _) => format!("local/{name}@{ver}"),
            (false, true) => format!("cargo/{name}@{ver}@{}", src.as_deref().unwrap_or("")),
            (false, false) => format!("cargo/{name}@{ver}"),
        };
        let realpath = if !local {
            loc.clone()
        } else {
            member_paths
                .get(name)
                .map_or_else(|| format!("{root_norm}/{name}@{ver}"), |d| norm_path(d))
        };
        let csum = p
            .checksum
            .as_ref()
            .map_or(String::new(), |c| format!("#{c}"));
        let resolution = format!("{name}@{ver} ({label}{csum})");
        state.insert(
            loc.clone(),
            PackageState {
                name: name.into(),
                version: Some(ver),
                resolution,
                local,
                realpath,
            },
        );
        if local {
            roots.insert(loc.clone());
        }
        exact.insert((name, &p.version, p.source.as_ref()), loc.clone());
        fallback.entry((name, &p.version)).or_insert(loc);
    }

    for p in &pkgs {
        let parent = &exact[&(p.name.as_str(), &p.version, p.source.as_ref())];
        for d in &p.dependencies {
            let k = (d.name.as_str(), &d.version);
            if let Some(c) = exact
                .get(&(k.0, k.1, d.source.as_ref()))
                .or_else(|| d.source.is_none().then(|| fallback.get(&k)).flatten())
            {
                edges.insert((parent.clone(), c.clone()));
            }
        }
    }
    InstallGraph {
        state,
        root_dependencies: roots.into_iter().collect(),
        edges: edges.into_iter().collect(),
    }
}

pub async fn load_cargo_lock(
    workspace_root: impl AsRef<Path>,
    max_bytes: u64,
    member_paths: &BTreeMap<String, PathBuf>,
) -> Result<Option<InstallGraph>> {
    let root = canonicalize_root(workspace_root.as_ref()).await?;
    let path = root.join("Cargo.lock");
    let Some(raw) = read_confined_utf8(&root, &path, max_bytes).await? else {
        return Ok(None);
    };
    let lf = Lockfile::from_str(&raw).map_err(|e| PmErr::Parse(path, e.to_string()))?;
    Ok(Some(lockfile_to_install_graph(&lf, &root, member_paths)))
}

fn parse_segs(raw: &str, root: &Path) -> Result<Vec<String>> {
    let bad = || PmErr::InvalidPath(root.join(raw));
    if raw.is_empty() || raw.contains(['\0', '\\']) {
        return Err(bad());
    }
    let mut segs = Vec::new();
    for c in Path::new(raw).components() {
        match c {
            Component::Normal(s) => segs.push(s.to_str().ok_or_else(bad)?.into()),
            Component::CurDir => {}
            _ => return Err(bad()),
        }
    }
    Ok(segs)
}

fn wildcard_match<T, U>(
    pat: &[T],
    text: &[U],
    star: impl Fn(&T) -> bool,
    eq: impl Fn(&T, &U) -> bool,
) -> bool {
    let (mut pi, mut ti, mut s) = (0, 0, None);
    while ti < text.len() {
        if pat.get(pi).is_some_and(&star) {
            (s, pi) = (Some((pi, ti)), pi + 1);
        } else if pat.get(pi).is_some_and(|p| eq(p, &text[ti])) {
            (pi, ti) = (pi + 1, ti + 1);
        } else if let Some((sp, st)) = s {
            (pi, ti, s) = (sp + 1, st + 1, Some((sp, st + 1)));
        } else {
            return false;
        }
    }
    pat[pi..].iter().all(star)
}

fn path_matches(pat: &[String], rel: &[String]) -> bool {
    wildcard_match(
        pat,
        rel,
        |s| s == "**",
        |p, t| {
            let (pc, tc): (Vec<_>, Vec<_>) = (p.chars().collect(), t.chars().collect());
            wildcard_match(&pc, &tc, |&c| c == '*', |&a, &b| a == '?' || a == b)
        },
    )
}

fn is_excluded(rel: &[String], excludes: &[Vec<String>]) -> bool {
    excludes.iter().any(|ex| {
        ex.is_empty()
            || path_matches(ex, rel)
            || (1..rel.len()).any(|n| path_matches(ex, &rel[..n]))
    })
}

async fn read_toml(root: &Path, path: &Path, max_bytes: u64) -> Result<Option<toml::Table>> {
    let Some(raw) = read_confined_utf8(root, path, max_bytes).await? else {
        return Ok(None);
    };
    toml::from_str(&raw)
        .map(Some)
        .map_err(|e| PmErr::Parse(path.to_path_buf(), e.to_string()))
}

async fn expand_member(
    root: &Path,
    pat: &[String],
    excludes: &[Vec<String>],
    out: &mut BTreeMap<PathBuf, bool>,
) -> Result<()> {
    let p_len = pat.iter().take_while(|s| !s.contains(['*', '?'])).count();
    let exact = p_len == pat.len();
    let prefix = pat[..p_len].to_vec();
    if is_excluded(&prefix, excludes) {
        return Ok(());
    }
    let start = prefix.iter().fold(root.to_path_buf(), |p, s| p.join(s));
    let dir = match canonicalize_contained(root, &start).await? {
        Some((d, m)) if m.is_dir() => d,
        _ if exact => return Err(PmErr::InvalidPath(start)),
        _ => return Ok(()),
    };
    if exact {
        out.insert(dir, false);
        return Ok(());
    }
    let max_depth = if pat.iter().any(|s| s == "**") {
        usize::MAX
    } else {
        pat.len()
    };
    let (mut seen, mut stack) = (HashSet::new(), vec![(prefix, dir)]);
    while let Some((rel, dir)) = stack.pop() {
        if !seen.insert(dir.clone()) {
            continue;
        }
        if path_matches(pat, &rel) {
            out.entry(dir.clone()).or_insert(true);
        }
        if rel.len() < max_depth
            && let Ok(mut rd) = tokio::fs::read_dir(&dir).await
        {
            while let Some(e) = rd.next_entry().await? {
                if let Some(name) = e.file_name().to_str() {
                    let mut next = rel.clone();
                    next.push(name.into());
                    if !is_excluded(&next, excludes)
                        && let Some((child, m)) = canonicalize_contained(root, &e.path()).await?
                        && m.is_dir()
                    {
                        stack.push((next, child));
                    }
                }
            }
        }
    }
    Ok(())
}

pub async fn load_workspace_manifests(
    workspace_root: impl AsRef<Path>,
    max_bytes: u64,
) -> Result<Option<BTreeMap<String, PathBuf>>> {
    let root = canonicalize_root(workspace_root.as_ref()).await?;
    let Some(root_m) = read_toml(&root, &root.join("Cargo.toml"), max_bytes).await? else {
        return Ok(None);
    };
    let mut dirs = BTreeMap::new();
    let pkg_name = |m: &toml::Table| m.get("package")?.get("name")?.as_str().map(str::to_owned);
    if let Some(name) = pkg_name(&root_m) {
        dirs.insert(name, root.clone());
    }
    if let Some(ws) = root_m.get("workspace").and_then(toml::Value::as_table) {
        let strs = |k| {
            ws.get(k)
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(toml::Value::as_str)
        };
        let excludes: Vec<_> = strs("exclude")
            .map(|e| parse_segs(e, &root))
            .collect::<Result<_>>()?;
        let mut members = BTreeMap::new();
        for pat in strs("members") {
            expand_member(&root, &parse_segs(pat, &root)?, &excludes, &mut members).await?;
        }
        members.remove(&root);
        for (dir, from_glob) in members {
            let mp = dir.join("Cargo.toml");
            if let Some(m) = read_toml(&root, &mp, max_bytes).await? {
                if let Some(name) = pkg_name(&m) {
                    dirs.insert(name, dir);
                }
            } else if !from_glob {
                return Err(PmErr::InvalidPath(mp));
            }
        }
    }
    Ok(Some(dirs))
}

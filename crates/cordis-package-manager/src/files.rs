//! Async filesystem helpers, manifest caching, symlink-aware realpath resolution,
//! and bounded concurrency utilities for native lockfile readers.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use futures_util::stream::{self, StreamExt};
use serde::Deserialize;
use tokio::sync::{Mutex, OnceCell};

/// Default upper bound on concurrent filesystem operations inside lockfile readers.
pub const CONCURRENCY_LIMIT: usize = 32;

/// Execute a collection of futures with bounded concurrency, preserving no particular order.
pub async fn run_bounded<I, F, T>(limit: usize, futures: I) -> Vec<T>
where
    I: IntoIterator<Item = F>,
    F: Future<Output = T>,
{
    stream::iter(futures)
        .buffer_unordered(limit.max(1))
        .collect()
        .await
}

/// Lazily map work items into futures and execute them with bounded concurrency,
/// preserving no particular order.
pub async fn run_bounded_map<I, Item, F, Fut, T>(limit: usize, items: I, f: F) -> Vec<T>
where
    I: IntoIterator<Item = Item>,
    F: FnMut(Item) -> Fut,
    Fut: Future<Output = T>,
{
    stream::iter(items)
        .map(f)
        .buffer_unordered(limit.max(1))
        .collect()
        .await
}

/// Returns `true` if `err` indicates a missing file or non-directory path component.
pub fn is_missing(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::NotFound {
        return true;
    }
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ENOTDIR) {
        return true;
    }
    false
}

/// Resolve symbolic links along `path` to obtain its canonical real path.
pub async fn realpath(path: &Path) -> io::Result<PathBuf> {
    tokio::fs::canonicalize(path).await
}

/// Lexically normalize `.` and `..` components without touching the filesystem.
pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Resolve `sub` relative to `base` lexically (like Node's `path.resolve(base, sub)`).
pub fn resolve_path(base: &Path, sub: impl AsRef<Path>) -> PathBuf {
    let sub = sub.as_ref();
    if sub.is_absolute() {
        normalize_lexical(sub)
    } else {
        normalize_lexical(&base.join(sub))
    }
}

/// Join POSIX-style path segments (`/` separators) and normalize `.` / `..`.
pub fn posix_join(a: &str, b: &str) -> String {
    let combined = if a.is_empty() || a == "." {
        b.to_string()
    } else if b.is_empty() || b == "." {
        a.to_string()
    } else {
        format!("{}/{}", a.trim_end_matches('/'), b.trim_start_matches('/'))
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(&last) = parts.last() {
                    if last != ".." {
                        parts.pop();
                    } else {
                        parts.push("..");
                    }
                } else {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

/// Whether `path` is equal to `dir` or strictly below it, without resolving symlinks.
pub fn is_within(path: &Path, dir: &Path) -> bool {
    let norm_path = normalize_lexical(path);
    let norm_dir = normalize_lexical(dir);
    if norm_dir == Path::new(".") {
        return norm_path.is_relative()
            && matches!(
                norm_path.components().next(),
                Some(Component::CurDir | Component::Normal(_))
            );
    }
    norm_path.starts_with(&norm_dir)
}

/// Converts paths below the project root to the canonical spelling of `real_root`.
#[derive(Debug, Clone)]
pub struct RootSpelling {
    real_root: PathBuf,
    native_root: PathBuf,
}

impl RootSpelling {
    pub async fn new(real_root: PathBuf) -> Self {
        let native_root = realpath(&real_root)
            .await
            .unwrap_or_else(|_| real_root.clone());
        Self {
            real_root,
            native_root,
        }
    }

    pub fn to_root(&self, path: &Path) -> PathBuf {
        let norm = normalize_lexical(path);
        for from in [&self.real_root, &self.native_root] {
            if let Ok(rel) = norm.strip_prefix(from) {
                return if rel.as_os_str().is_empty() {
                    self.real_root.clone()
                } else {
                    self.real_root.join(rel)
                };
            }
        }
        norm
    }
}

/// Read a UTF-8 text file, returning `Ok(None)` if it does not exist.
pub async fn read_text(path: &Path) -> io::Result<Option<String>> {
    match tokio::fs::read_to_string(path).await {
        Ok(text) => Ok(Some(text)),
        Err(err) if is_missing(&err) => Ok(None),
        Err(err) => Err(err),
    }
}

/// The subset of `package.json` fields that lockfile readers inspect.
#[derive(Debug, Clone, Default)]
pub struct ManifestSummary {
    pub name: Option<String>,
    pub version: Option<String>,
}

#[derive(Deserialize)]
struct RawManifestSummary {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

fn parse_manifest_summary(text: &str) -> Option<ManifestSummary> {
    let raw: RawManifestSummary = sonic_rs::from_str(text).ok()?;
    Some(ManifestSummary {
        name: raw.name,
        version: raw.version,
    })
}

type ManifestCell = Arc<OnceCell<Option<ManifestSummary>>>;
type ManifestCache = Arc<Mutex<HashMap<PathBuf, ManifestCell>>>;

/// Cached per-directory `package.json` reader. Each state read creates its own instance
/// so before/after snapshots never share stale manifests.
#[derive(Clone, Default)]
pub struct ManifestReader {
    cache: ManifestCache,
}

impl ManifestReader {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn read_manifest(&self, dir: &Path) -> Option<ManifestSummary> {
        let key = normalize_lexical(dir);
        let cell = {
            let mut guard = self.cache.lock().await;
            guard
                .entry(key.clone())
                .or_insert_with(|| Arc::new(OnceCell::new()))
                .clone()
        };
        cell.get_or_init(|| async move {
            let text = read_text(&key.join("package.json")).await.ok()??;
            parse_manifest_summary(&text)
        })
        .await
        .clone()
    }

    pub async fn read_name(&self, dir: &Path) -> Option<String> {
        self.read_manifest(dir).await.and_then(|m| m.name)
    }
}

/// Resolves the real directory of a package location in a hoisted layout, caching
/// parent directory `realpath` lookups across siblings.
#[derive(Clone)]
pub struct Locator {
    root: PathBuf,
    real_root: PathBuf,
    parents: Arc<Mutex<HashMap<PathBuf, Arc<OnceCell<PathBuf>>>>>,
}

impl Locator {
    pub async fn new(root: &Path) -> Self {
        let root_norm = normalize_lexical(root);
        let real_root = realpath(&root_norm)
            .await
            .unwrap_or_else(|_| root_norm.clone());
        Self {
            root: root_norm,
            real_root,
            parents: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn locate(&self, location: &str, local: bool) -> String {
        let path = resolve_path(&self.root, location);
        let fallback = resolve_path(&self.real_root, location);
        if local {
            return realpath(&path)
                .await
                .unwrap_or(fallback)
                .to_string_lossy()
                .into_owned();
        }
        let parent = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.root.clone());
        let fallback_parent = fallback
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.real_root.clone());
        let cell = {
            let mut guard = self.parents.lock().await;
            guard
                .entry(parent.clone())
                .or_insert_with(|| Arc::new(OnceCell::new()))
                .clone()
        };
        let real_parent = cell
            .get_or_init(|| async move { realpath(&parent).await.unwrap_or(fallback_parent) })
            .await;
        match path.file_name() {
            Some(name) => real_parent.join(name).to_string_lossy().into_owned(),
            None => real_parent.to_string_lossy().into_owned(),
        }
    }
}

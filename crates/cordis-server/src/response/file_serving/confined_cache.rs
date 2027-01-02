use super::path::resolve_root_url;
use crate::Res;
use cordis_fs::{ArcSwapOption, EntryType, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, StatOptions, WatchedRoot};
use std::borrow::Borrow;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use url::Url;

const SINGLE_FILE_ROOT_CACHE_MAX: usize = 64;

struct PathEntryCheck {
  entry_type: EntryType,
  dev: u64,
  ino: u64,
  symlink_mtime: Option<i64>,
}

struct RootValidation {
  urls: Box<[Url]>,
  checks: Box<[PathEntryCheck]>,
  target_id: Option<(u64, u64)>,
}

struct ConfinedRootInner {
  root: Url,
  fs: Fs,
}

/// A canonicalized, intercept-confined filesystem root validated for the current request.
#[derive(Clone)]
pub(in super::super) struct ConfinedRoot(Arc<ConfinedRootInner>);

impl ConfinedRoot {
  #[inline]
  pub(in super::super) fn root(&self) -> &Url {
    &self.0.root
  }

  #[inline]
  pub(in super::super) fn fs(&self) -> &Fs {
    &self.0.fs
  }
}

#[derive(Clone)]
enum RootValidity {
  Watched(WatchedRoot),
  Stat(Arc<RootValidation>),
}

struct CachedConfinedRoot {
  cache_identity: (u64, u64),
  raw_root: Url,
  confined: ConfinedRoot,
  validity: Option<RootValidity>,
}

/// Per-instance confined-root cache used by static-file middleware.
pub(super) struct ConfinedRootCache {
  fs: Fs,
  raw_root: Url,
  entry: ArcSwapOption<CachedConfinedRoot>,
}

impl ConfinedRootCache {
  pub(super) fn new(fs: Fs, root: &str) -> Res<Self> {
    let raw_root = resolve_root_url(&fs, root)?;
    Ok(Self { fs, raw_root, entry: ArcSwapOption::empty() })
  }

  pub(super) async fn resolve(&self) -> Result<ConfinedRoot, FsError> {
    let fs = &self.fs;
    let raw_root = &self.raw_root;
    let identity = fs.cache_identity();
    let prev_confined = {
      let loaded = self.entry.load();
      let mut stat_check = None;
      let mut prev = None;
      if let Some(entry) = loaded.as_deref()
        && entry.cache_identity == identity
      {
        if entry.raw_root == *raw_root
          && let Some(ref validity) = entry.validity
        {
          if is_watched_valid(fs, raw_root, validity) {
            return Ok(entry.confined.clone());
          }
          if let RootValidity::Stat(v) = validity {
            stat_check = Some((entry.confined.clone(), Arc::clone(v)));
          }
        }
        prev = Some(entry.confined.clone());
      }
      drop(loaded);
      if let Some((confined, v)) = stat_check
        && validation_permitted(fs, &v)
        && validate_cached_root(fs, raw_root, &v).await
      {
        return Ok(confined);
      }
      prev
    };
    let real = fs.realpath(raw_root.clone()).await?;
    let trimmed = real.as_str().trim_end_matches('/');
    let confined = match prev_confined.filter(|c| c.root().as_str().trim_end_matches('/') == trimmed) {
      Some(reused) => reused,
      None => confine_root_dir(fs, trimmed)?,
    };
    let validity = capture_root_validity(fs, raw_root, confined.root()).await;
    if fs.cache_identity() == identity {
      self.entry.store(Some(Arc::new(CachedConfinedRoot { cache_identity: identity, raw_root: raw_root.clone(), confined: confined.clone(), validity })));
    }
    Ok(confined)
  }
}

struct SharedRootEntry {
  raw_root: Url,
  confined: ConfinedRoot,
  validity: RootValidity,
  last_touch: AtomicU64,
}

impl SharedRootEntry {
  #[inline]
  fn touch(&self) {
    let cur = SINGLE_FILE_ROOT_EPOCH.load(Ordering::Relaxed).wrapping_add(1);
    if self.last_touch.load(Ordering::Relaxed) != cur {
      self.last_touch.store(cur, Ordering::Relaxed);
    }
  }
}

#[derive(Clone, PartialEq, Eq)]
struct SharedRootKey {
  fs_id: u64,
  mount_gen: u64,
  policy_id: u64,
  root: Arc<str>,
}

trait SharedRootKeyLike {
  fn parts(&self) -> (u64, u64, u64, &str);
}

impl SharedRootKeyLike for SharedRootKey {
  #[inline]
  fn parts(&self) -> (u64, u64, u64, &str) {
    (self.fs_id, self.mount_gen, self.policy_id, &self.root)
  }
}

impl Hash for SharedRootKey {
  #[inline]
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.parts().hash(state);
  }
}

impl<'a> Borrow<dyn SharedRootKeyLike + 'a> for SharedRootKey {
  #[inline]
  fn borrow(&self) -> &(dyn SharedRootKeyLike + 'a) {
    self
  }
}

impl PartialEq for dyn SharedRootKeyLike + '_ {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    self.parts() == other.parts()
  }
}

impl Eq for dyn SharedRootKeyLike + '_ {}

impl Hash for dyn SharedRootKeyLike + '_ {
  #[inline]
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.parts().hash(state);
  }
}

struct SharedRootKeyRef<'a>(u64, u64, u64, &'a str);

impl SharedRootKeyLike for SharedRootKeyRef<'_> {
  #[inline]
  fn parts(&self) -> (u64, u64, u64, &str) {
    (self.0, self.1, self.2, self.3)
  }
}

type SharedRootSnapshot = cordis_core::FastMap<SharedRootKey, Arc<SharedRootEntry>>;

static SINGLE_FILE_ROOT_EPOCH: AtomicU64 = AtomicU64::new(2);

#[derive(Default)]
struct SharedRootCacheWriter {
  entries: SharedRootSnapshot,
}

impl SharedRootCacheWriter {
  fn insert(&mut self, key: SharedRootKey, entry: Arc<SharedRootEntry>) {
    self.entries.insert(key, entry);
    while self.entries.len() > SINGLE_FILE_ROOT_CACHE_MAX {
      if let Some(evict_key) = self.entries.iter().min_by_key(|(_, v)| v.last_touch.load(Ordering::Relaxed)).map(|(k, _)| k.clone()) {
        self.entries.remove(&evict_key);
      } else {
        break;
      }
    }
  }

  fn remove(&mut self, key: &SharedRootKey) {
    self.entries.remove(key);
  }
}

static SINGLE_FILE_ROOT_SNAPSHOT: LazyLock<ArcSwapOption<SharedRootSnapshot>> = LazyLock::new(ArcSwapOption::empty);
static SINGLE_FILE_ROOT_WRITER: LazyLock<Mutex<SharedRootCacheWriter>> = LazyLock::new(|| Mutex::new(SharedRootCacheWriter::default()));

fn is_windows_drive_root(path: &str) -> bool {
  let b = path.as_bytes();
  (b.len() == 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':') || (b.len() == 5 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2..].eq_ignore_ascii_case(b"%3a"))
}

fn push_prefix_urls(url: &Url, out: &mut Vec<Url>) {
  let path = url.path().trim_end_matches('/');
  if path.is_empty() {
    return;
  }
  let bytes = path.as_bytes();
  let mut i = usize::from(bytes[0] == b'/');
  while i < bytes.len() {
    let seg_end = bytes[i..].iter().position(|&b| b == b'/').map_or(bytes.len(), |off| i + off);
    if seg_end > i {
      let prefix = &path[..seg_end];
      if !is_windows_drive_root(prefix) {
        let mut u = url.clone();
        u.set_path(prefix);
        if !out.contains(&u) {
          out.push(u);
        }
      }
    }
    i = seg_end.saturating_add(1);
  }
}

async fn capture_root_validation(fs: &Fs, raw_root: &Url, canonical_root: &Url) -> Option<RootValidation> {
  let mut urls = Vec::new();
  push_prefix_urls(raw_root, &mut urls);
  let differs = raw_root.as_str().trim_end_matches('/') != canonical_root.as_str().trim_end_matches('/');
  if differs {
    push_prefix_urls(canonical_root, &mut urls);
  }
  if urls.is_empty() {
    return None;
  }
  let batch = fs.resolve_and_stat_batch(&urls, StatOptions { follow: false }).await.ok()?;
  if batch.len() != urls.len() {
    return None;
  }
  let mut checks = Vec::with_capacity(urls.len());
  let mut has_symlink = false;
  for res in batch {
    let ls = res.ok()?.stats;
    let (dev, ino) = (ls.dev?, ls.ino?);
    let is_symlink = ls.entry_type == EntryType::Symlink;
    has_symlink |= is_symlink;
    checks.push(PathEntryCheck { entry_type: ls.entry_type, dev, ino, symlink_mtime: is_symlink.then_some(ls.mtime_ms) });
  }
  let target_id = if has_symlink || differs {
    let st = fs.stat(raw_root).await.ok()?;
    if st.entry_type != EntryType::Directory {
      return None;
    }
    Some((st.dev?, st.ino?))
  } else {
    None
  };
  Some(RootValidation { urls: urls.into_boxed_slice(), checks: checks.into_boxed_slice(), target_id })
}

#[inline]
fn validation_permitted(fs: &Fs, v: &RootValidation) -> bool {
  fs.policy().is_none_or(|p| v.urls.iter().all(|u| p.permits(u, FsPermissionSet::READ)))
}

async fn validate_cached_root(fs: &Fs, raw_root: &Url, v: &RootValidation) -> bool {
  let Ok(batch) = fs.resolve_and_stat_batch(&v.urls, StatOptions { follow: false }).await else { return false };
  if batch.len() != v.checks.len() {
    return false;
  }
  for (check, res) in v.checks.iter().zip(batch) {
    let Ok(r) = res else { return false };
    let ls = r.stats;
    if ls.entry_type != check.entry_type || ls.dev != Some(check.dev) || ls.ino != Some(check.ino) || check.symlink_mtime.is_some_and(|m| ls.mtime_ms != m) {
      return false;
    }
  }
  if let Some((tdev, tino)) = v.target_id {
    let Ok(st) = fs.stat(raw_root).await else { return false };
    if st.entry_type != EntryType::Directory || st.dev != Some(tdev) || st.ino != Some(tino) {
      return false;
    }
  }
  true
}

fn confine_root_dir(fs: &Fs, trimmed: &str) -> Result<ConfinedRoot, FsError> {
  let pfx = format!("{trimmed}/");
  let root = Url::parse(&pfx).map_err(|e| FsError::new(FsErrorCode::InvalidPath, None, e.to_string()))?;
  let intercept = FsIntercept::allow(pfx, FsPermissionSet::READ);
  Ok(ConfinedRoot(Arc::new(ConfinedRootInner { fs: fs.with_intercept(intercept)?, root })))
}

async fn capture_root_validity(fs: &Fs, raw_root: &Url, canonical_root: &Url) -> Option<RootValidity> {
  if raw_root.as_str().trim_end_matches('/') == canonical_root.as_str().trim_end_matches('/')
    && let Some(watched) = fs.watch_root(raw_root).await
  {
    return Some(RootValidity::Watched(watched));
  }
  capture_root_validation(fs, raw_root, canonical_root).await.map(|v| RootValidity::Stat(Arc::new(v)))
}

#[inline]
fn is_watched_valid(fs: &Fs, raw_root: &Url, validity: &RootValidity) -> bool {
  matches!(validity, RootValidity::Watched(w) if w.is_valid()) && fs.policy().is_none_or(|p| p.permits(raw_root, FsPermissionSet::READ))
}

pub(in super::super) async fn resolve_shared_confined_root(fs: &Fs, root_str: &str) -> Result<ConfinedRoot, FsError> {
  let direct_key = root_str.contains("://") || std::path::Path::new(root_str).is_absolute();
  let initial_raw_root = if direct_key { None } else { Some(resolve_root_url(fs, root_str).map_err(|e| FsError::new(FsErrorCode::InvalidPath, None, e.to_string()))?) };
  let (fs_id, mount_gen) = fs.cache_identity();
  let policy_id = fs.policy_id();
  let key_str = initial_raw_root.as_ref().map_or(root_str, Url::as_str);

  let mut stale_raw_root = None;
  let stat_entry = {
    let snap = SINGLE_FILE_ROOT_SNAPSHOT.load();
    let lookup = SharedRootKeyRef(fs_id, mount_gen, policy_id, key_str);
    match snap.as_deref().and_then(|m| m.get(&lookup as &dyn SharedRootKeyLike)) {
      Some(entry) if is_watched_valid(fs, &entry.raw_root, &entry.validity) => {
        entry.touch();
        return Ok(entry.confined.clone());
      }
      Some(entry) => Some(Arc::clone(entry)),
      None => None,
    }
  };
  if let Some(entry) = stat_entry {
    if let RootValidity::Stat(ref v) = entry.validity
      && validation_permitted(fs, v)
      && validate_cached_root(fs, &entry.raw_root, v).await
    {
      entry.touch();
      return Ok(entry.confined.clone());
    }
    stale_raw_root = Some(entry.raw_root.clone());
  }

  let raw_root = match initial_raw_root.or(stale_raw_root) {
    Some(u) => u,
    None => resolve_root_url(fs, root_str).map_err(|e| FsError::new(FsErrorCode::InvalidPath, None, e.to_string()))?,
  };
  let real = fs.realpath(raw_root.clone()).await?;
  let confined = confine_root_dir(fs, real.as_str().trim_end_matches('/'))?;
  let validity = capture_root_validity(fs, &raw_root, confined.root()).await;
  if fs.cache_identity() == (fs_id, mount_gen) {
    let store_key = SharedRootKey { fs_id, mount_gen, policy_id, root: Arc::from(if direct_key { root_str } else { raw_root.as_str() }) };
    let mut cache = cordis_core::lock::lock(&SINGLE_FILE_ROOT_WRITER);
    if let Some(validity) = validity {
      let ts = SINGLE_FILE_ROOT_EPOCH.fetch_add(2, Ordering::Relaxed);
      cache.insert(store_key, Arc::new(SharedRootEntry { raw_root, confined: confined.clone(), validity, last_touch: AtomicU64::new(ts) }));
    } else {
      cache.remove(&store_key);
    }
    SINGLE_FILE_ROOT_SNAPSHOT.store(Some(Arc::new(cache.entries.clone())));
  }
  Ok(confined)
}

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use cordis_core::lock;
use cordis_fs::{Fs, FsResult, PathInput, WatchEvent, WatchEventKind, WatchOptions, Watcher};

use crate::cache::{TemplateCache, TemplateId, normalize_path};

const DEFAULT_TEMPLATE_DEBOUNCE_MS: u64 = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateWatchInvalidation {
  pub path: PathBuf,
  pub kind: WatchEventKind,
  pub invalidated: Vec<TemplateId>,
}
pub type InvalidationListener = Arc<dyn Fn(TemplateWatchInvalidation) + Send + Sync>;

pub struct TemplateWatcher {
  watcher: Arc<Watcher>,
  unsub: Mutex<Option<Box<dyn FnOnce() + Send>>>,
  owns_watcher: bool,
}
impl TemplateWatcher {
  pub fn watch(fs: &Fs, root: impl Into<PathInput>, cache: Arc<RwLock<TemplateCache>>, debounce_ms: Option<u64>, on_inv: Option<InvalidationListener>) -> FsResult<Self> {
    Ok(Self::attach_inner(fs.watch_with(root, WatchOptions { filter: None, debounce_ms: debounce_ms.or(Some(DEFAULT_TEMPLATE_DEBOUNCE_MS)) })?, cache, on_inv, true))
  }
  pub fn attach(watcher: Arc<Watcher>, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>) -> Self {
    Self::attach_inner(watcher, cache, on_inv, false)
  }
  fn attach_inner(watcher: Arc<Watcher>, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>, owns_watcher: bool) -> Self {
    let is_file = watcher.url().scheme() == "file";
    let raw_root = url_to_normalized_path(watcher.url().to_file_path(), watcher.url().path());
    let canon_root: Arc<std::sync::OnceLock<Option<PathBuf>>> = Arc::new(std::sync::OnceLock::new());
    if !is_file {
      let _ = canon_root.set(None);
    } else {
      #[cfg(feature = "server")]
      if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let (cell, root) = (Arc::clone(&canon_root), raw_root.clone());
        handle.spawn_blocking(move || {
          let _ = cell.get_or_init(|| canonicalize_distinct(&root));
        });
      }
    }
    let unsub = watcher.on_event(move |ev: WatchEvent| {
      let canon = canon_root.get_or_init(|| canonicalize_distinct(&raw_root)).as_deref();
      let path = url_to_normalized_path(ev.url.to_file_path(), ev.url.path());
      let is_root = path == raw_root || canon == Some(path.as_path());
      let rel_path = canon.and_then(|c| path.strip_prefix(c).ok()).or_else(|| path.strip_prefix(&raw_root).ok()).map(normalize_path).filter(|p| !p.as_os_str().is_empty());
      let alt_path = canon.zip(rel_path.as_deref()).map(|(c, rp)| normalize_path(&if path.starts_with(c) { raw_root.join(rp) } else { c.join(rp) }));
      let path_keys = [Some(path.as_path()), alt_path.as_deref(), rel_path.as_deref()];
      let inv = match ev.kind {
        WatchEventKind::Any | WatchEventKind::RemoveDir | WatchEventKind::CreateDir if is_root => Some(lock::write(&cache).evict_dir_prefixes(&[Some(raw_root.as_path()), canon, None], true)),
        WatchEventKind::RemoveDir | WatchEventKind::CreateDir => Some(lock::write(&cache).evict_dir_prefixes(&path_keys, false)),
        WatchEventKind::Any if is_template_path(&path) => {
          let mut c = lock::write(&cache);
          let mut evicted = c.evict_paths(&path_keys);
          evicted.extend(c.evict_dir_prefixes(&path_keys, false));
          Some(evicted)
        }
        WatchEventKind::Remove | WatchEventKind::Create | WatchEventKind::Modify if is_template_path(&path) => Some(lock::write(&cache).evict_paths(&path_keys)),
        WatchEventKind::Any => lock::read(&cache).has_dir_prefixes(&path_keys).then(|| lock::write(&cache).evict_dir_prefixes(&path_keys, false)).filter(|e| !e.is_empty()),
        _ => None,
      };
      if let (Some(invalidated), Some(l)) = (inv, on_inv.as_ref()) {
        l(TemplateWatchInvalidation { path, kind: ev.kind, invalidated });
      }
    });
    Self { watcher, unsub: Mutex::new(Some(unsub)), owns_watcher }
  }
  pub fn dispose(&self) {
    if let Some(u) = lock::lock(&self.unsub).take() {
      u();
    }
    if self.owns_watcher {
      self.watcher.dispose();
    }
  }
}
impl Drop for TemplateWatcher {
  fn drop(&mut self) {
    self.dispose();
  }
}

fn canonicalize_distinct(root: &Path) -> Option<PathBuf> {
  std::fs::canonicalize(root).ok().map(|c| normalize_path(&c)).filter(|c| c != root)
}

fn url_to_normalized_path(file_path: Result<PathBuf, ()>, raw_path: &str) -> PathBuf {
  let path = file_path.unwrap_or_else(|()| cordis_fs::decode_percent_strict(raw_path).map_or_else(|| PathBuf::from(raw_path), PathBuf::from));
  normalize_path(&path)
}

pub fn is_template_path(path: &Path) -> bool {
  path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("cordis") || e.eq_ignore_ascii_case("astro"))
}

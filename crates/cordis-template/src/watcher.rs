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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TemplateWatchEviction {
  #[default]
  Immediate,
  OnRemoveOnly,
}

#[derive(Debug, Clone, Default)]
pub struct TemplateWatchOptions {
  pub root_dir: Option<PathBuf>,
  pub eviction: TemplateWatchEviction,
  pub debounce_ms: Option<u64>,
}
impl TemplateWatchOptions {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_root_dir(mut self, root_dir: impl Into<PathBuf>) -> Self {
    self.root_dir = Some(root_dir.into());
    self
  }
  pub fn with_eviction(mut self, eviction: TemplateWatchEviction) -> Self {
    self.eviction = eviction;
    self
  }
  pub fn with_debounce_ms(mut self, debounce_ms: u64) -> Self {
    self.debounce_ms = Some(debounce_ms);
    self
  }
}

pub struct TemplateWatcher {
  watcher: Arc<Watcher>,
  unsub: Mutex<Option<Box<dyn FnOnce() + Send>>>,
  owns_watcher: bool,
}
impl TemplateWatcher {
  pub fn watch(fs: &Fs, root: impl Into<PathInput>, cache: Arc<RwLock<TemplateCache>>, debounce_ms: Option<u64>, on_inv: Option<InvalidationListener>) -> FsResult<Self> {
    Self::watch_with_root(fs, root, None, cache, debounce_ms, on_inv)
  }
  pub fn watch_with_root(
    fs: &Fs, watch_root: impl Into<PathInput>, root_dir: Option<PathBuf>, cache: Arc<RwLock<TemplateCache>>, debounce_ms: Option<u64>, on_inv: Option<InvalidationListener>,
  ) -> FsResult<Self> {
    Self::watch_with_options(fs, watch_root, cache, TemplateWatchOptions { root_dir, eviction: TemplateWatchEviction::Immediate, debounce_ms }, on_inv)
  }
  pub fn watch_with_options(fs: &Fs, watch_root: impl Into<PathInput>, cache: Arc<RwLock<TemplateCache>>, options: TemplateWatchOptions, on_inv: Option<InvalidationListener>) -> FsResult<Self> {
    let watcher = fs.watch_with(watch_root, WatchOptions { filter: None, debounce_ms: options.debounce_ms.or(Some(DEFAULT_TEMPLATE_DEBOUNCE_MS)) })?;
    Ok(Self::attach_inner(watcher, options, cache, on_inv, true))
  }
  pub fn attach(watcher: Arc<Watcher>, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>) -> Self {
    Self::attach_with_root(watcher, None, cache, on_inv)
  }
  pub fn attach_with_root(watcher: Arc<Watcher>, root_dir: Option<PathBuf>, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>) -> Self {
    Self::attach_inner(watcher, TemplateWatchOptions { root_dir, ..Default::default() }, cache, on_inv, false)
  }
  pub fn attach_with_options(watcher: Arc<Watcher>, cache: Arc<RwLock<TemplateCache>>, options: TemplateWatchOptions, on_inv: Option<InvalidationListener>) -> Self {
    Self::attach_inner(watcher, options, cache, on_inv, false)
  }
  fn attach_inner(watcher: Arc<Watcher>, options: TemplateWatchOptions, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>, owns_watcher: bool) -> Self {
    lock::write(&cache).enable_watcher_index();
    let is_file = watcher.url().scheme() == "file";
    let root_confined = options.root_dir.is_some();
    let evict_on_modify = options.eviction == TemplateWatchEviction::Immediate;
    let raw_root = options.root_dir.map(|d| normalize_path(&d)).unwrap_or_else(|| url_to_normalized_path(watcher.url().to_file_path(), watcher.url().path()));
    type CanonPair = (Option<PathBuf>, Option<PathBuf>);
    let canon_root: Arc<Mutex<Option<CanonPair>>> = Arc::new(Mutex::new((!is_file).then_some((None, None))));
    if is_file {
      #[cfg(not(target_arch = "wasm32"))]
      let spawned = tokio::runtime::Handle::try_current()
        .map(|handle| {
          let (cell, root) = (Arc::clone(&canon_root), raw_root.clone());
          handle.spawn_blocking(move || {
            let resolved = canonicalize_distinct(&root);
            lock::lock(&cell).get_or_insert((resolved, None));
          });
        })
        .is_ok();
      #[cfg(target_arch = "wasm32")]
      let spawned = false;
      if !spawned {
        *lock::lock(&canon_root) = Some((canonicalize_distinct(&raw_root), None));
      }
    }
    let unsub = watcher.on_event(move |ev: WatchEvent| {
      let path = url_to_normalized_path(ev.url.to_file_path(), ev.url.path());
      let (canon, prev_canon) = if is_file {
        let mut cached = lock::lock(&canon_root);
        let (cur, prev) = cached.get_or_insert_with(|| (canonicalize_distinct(&raw_root), None));
        if path == raw_root
          || cur.as_deref() == Some(path.as_path())
          || prev.as_deref() == Some(path.as_path())
          || (!path.starts_with(&raw_root) && cur.as_deref().is_none_or(|c| !path.starts_with(c)))
        {
          let fresh = canonicalize_distinct(&raw_root);
          if fresh != *cur {
            *prev = cur.take();
            *cur = fresh;
          }
        }
        (cur.clone(), prev.clone())
      } else {
        (None, None)
      };
      let canon_ref = canon.as_deref();
      let prev_ref = prev_canon.as_deref().filter(|p| Some(*p) != canon_ref);
      let is_root = path == raw_root || canon_ref == Some(path.as_path()) || prev_ref == Some(path.as_path());
      let rel_path = canon_ref
        .and_then(|c| path.strip_prefix(c).ok())
        .or_else(|| path.strip_prefix(&raw_root).ok())
        .or_else(|| prev_ref.and_then(|p| path.strip_prefix(p).ok()))
        .map(normalize_path)
        .filter(|p| !p.as_os_str().is_empty());
      if root_confined && !is_root && rel_path.is_none() {
        return;
      }
      let alt_raw = rel_path.as_deref().filter(|_| !path.starts_with(&raw_root)).map(|rp| normalize_path(&raw_root.join(rp)));
      let alt_canon = canon_ref.zip(rel_path.as_deref()).filter(|(c, _)| !path.starts_with(c)).map(|(c, rp)| normalize_path(&c.join(rp)));
      let keys = [Some(path.as_path()), alt_raw.as_deref(), alt_canon.as_deref(), rel_path.as_deref()];
      let evict_if_dir = |non_empty: bool| {
        let has = lock::read(&cache).has_dir_prefixes(&keys, false);
        has.then(|| lock::write(&cache).evict_dir_prefixes(&keys, false)).filter(|e| !non_empty || !e.is_empty())
      };
      let is_tpl = is_template_path(&path);
      let inv = match ev.kind {
        WatchEventKind::RemoveDir if is_root => Some(lock::write(&cache).evict_dir_prefixes(&[Some(raw_root.as_path()), canon_ref, prev_ref], true)),
        WatchEventKind::Any | WatchEventKind::CreateDir if is_root => {
          Some(if evict_on_modify { lock::write(&cache).evict_dir_prefixes(&[Some(raw_root.as_path()), canon_ref, prev_ref], true) } else { Vec::new() })
        }
        WatchEventKind::RemoveDir => evict_if_dir(false),
        WatchEventKind::CreateDir => {
          if evict_on_modify {
            evict_if_dir(false)
          } else {
            Some(Vec::new())
          }
        }
        WatchEventKind::Any if is_tpl => Some(if evict_on_modify {
          let mut c = lock::write(&cache);
          let mut evicted = c.evict_paths(&keys);
          if c.has_dir_prefixes(&keys, true) {
            evicted.extend(c.evict_dir_prefixes(&keys, false));
          }
          evicted
        } else {
          Vec::new()
        }),
        WatchEventKind::Remove if is_tpl => Some(lock::write(&cache).evict_paths(&keys)),
        WatchEventKind::Create | WatchEventKind::Modify if is_tpl => Some(if evict_on_modify { lock::write(&cache).evict_paths(&keys) } else { Vec::new() }),
        WatchEventKind::Any => {
          if evict_on_modify {
            evict_if_dir(true)
          } else {
            lock::read(&cache).has_dir_prefixes(&keys, false).then(Vec::new)
          }
        }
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
  normalize_path(&file_path.unwrap_or_else(|()| PathBuf::from(cordis_fs::decode_percent_strict(raw_path).unwrap_or_else(|| raw_path.to_owned()))))
}

pub fn is_template_path(path: &Path) -> bool {
  path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("cordis") || e.eq_ignore_ascii_case("astro"))
}

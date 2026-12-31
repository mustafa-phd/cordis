use super::{TemplateCache, TemplateId, evict::WatchEvict, normalize_path};
use cordis_core::lock;
use cordis_fs::{Fs, FsResult, PathInput, WatchEvent, WatchEventKind, WatchOptions, Watcher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
const DEFAULT_TEMPLATE_DEBOUNCE_MS: u64 = 50;
const CANON_MISS_REFRESH_COOLDOWN: Duration = Duration::from_millis(250);
struct CanonRootState {
  initialized: bool,
  cur: Option<Arc<Path>>,
  prev: Option<Arc<Path>>,
  last_miss_refresh: Option<Instant>,
}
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
    (self.root_dir = Some(root_dir.into()), self).1
  }
  pub fn with_eviction(mut self, eviction: TemplateWatchEviction) -> Self {
    (self.eviction = eviction, self).1
  }
  pub fn with_debounce_ms(mut self, debounce_ms: u64) -> Self {
    (self.debounce_ms = Some(debounce_ms), self).1
  }
}
pub struct TemplateWatcher {
  watcher: Arc<Watcher>,
  unsub: Mutex<Option<Box<dyn FnOnce() + Send>>>,
  owns_watcher: bool,
}
impl TemplateWatcher {
  fn make_watch_options(debounce_ms: Option<u64>) -> WatchOptions {
    WatchOptions { filter: None, debounce_ms: debounce_ms.or(Some(DEFAULT_TEMPLATE_DEBOUNCE_MS)), recursive: true }
  }
  pub fn watch(fs: &Fs, root: impl Into<PathInput>, cache: Arc<RwLock<TemplateCache>>, debounce_ms: Option<u64>, on_inv: Option<InvalidationListener>) -> FsResult<Self> {
    Self::watch_with_root(fs, root, None, cache, debounce_ms, on_inv)
  }
  pub fn watch_with_root(
    fs: &Fs, watch_root: impl Into<PathInput>, root_dir: Option<PathBuf>, cache: Arc<RwLock<TemplateCache>>, debounce_ms: Option<u64>, on_inv: Option<InvalidationListener>,
  ) -> FsResult<Self> {
    Self::watch_with_options(fs, watch_root, cache, TemplateWatchOptions { root_dir, eviction: TemplateWatchEviction::Immediate, debounce_ms }, on_inv)
  }
  pub fn watch_with_options(fs: &Fs, watch_root: impl Into<PathInput>, cache: Arc<RwLock<TemplateCache>>, options: TemplateWatchOptions, on_inv: Option<InvalidationListener>) -> FsResult<Self> {
    let watcher = fs.watch_with(watch_root, Self::make_watch_options(options.debounce_ms))?;
    Ok(Self::attach_inner(watcher, options, cache, on_inv, true))
  }
  pub async fn watch_async(fs: &Fs, root: impl Into<PathInput>, cache: Arc<RwLock<TemplateCache>>, debounce_ms: Option<u64>, on_inv: Option<InvalidationListener>) -> FsResult<Self> {
    Self::watch_async_with_root(fs, root, None, cache, debounce_ms, on_inv).await
  }
  pub async fn watch_async_with_root(
    fs: &Fs, watch_root: impl Into<PathInput>, root_dir: Option<PathBuf>, cache: Arc<RwLock<TemplateCache>>, debounce_ms: Option<u64>, on_inv: Option<InvalidationListener>,
  ) -> FsResult<Self> {
    Self::watch_async_with_options(fs, watch_root, cache, TemplateWatchOptions { root_dir, eviction: TemplateWatchEviction::Immediate, debounce_ms }, on_inv).await
  }
  pub async fn watch_async_with_options(
    fs: &Fs, watch_root: impl Into<PathInput>, cache: Arc<RwLock<TemplateCache>>, options: TemplateWatchOptions, on_inv: Option<InvalidationListener>,
  ) -> FsResult<Self> {
    let watcher = fs.watch_async_with(watch_root, Self::make_watch_options(options.debounce_ms)).await?;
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
    let (is_file, root_confined, evict_on_modify) = (watcher.url().scheme() == "file", options.root_dir.is_some(), options.eviction == TemplateWatchEviction::Immediate);
    let raw_root = options.root_dir.map_or_else(|| url_to_normalized_path(watcher.url().to_file_path(), watcher.url().path()), |d| normalize_path(&d));
    type CanonRootCell = Arc<RwLock<CanonRootState>>;
    let canon_root: CanonRootCell = Arc::new(RwLock::new(CanonRootState { initialized: !is_file, cur: None, prev: None, last_miss_refresh: None }));
    if is_file {
      let init = |cell: &CanonRootCell, root: &Path| {
        if lock::read(cell).initialized {
          return;
        }
        let fresh: Option<Arc<Path>> = canonicalize_distinct(root).map(Arc::from);
        let mut state = lock::write(cell);
        if !state.initialized {
          state.initialized = true;
          state.cur = fresh;
        }
      };
      if let Ok(h) = tokio::runtime::Handle::try_current() {
        let (cell, root) = (Arc::clone(&canon_root), raw_root.clone());
        h.spawn_blocking(move || init(&cell, &root));
      } else {
        init(&canon_root, &raw_root);
      }
    }
    let unsub = watcher.on_event(move |ev: WatchEvent| {
      let path = url_to_normalized_path(ev.url.to_file_path(), ev.url.path());
      let is_tpl = is_template_path(&path);
      let from_path = ev.from_url.as_ref().map(|u| url_to_normalized_path(u.to_file_path(), u.path()));
      let from_is_tpl = from_path.as_deref().is_some_and(is_template_path);
      if (!is_tpl && matches!(ev.kind, WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Remove)) || (ev.kind == WatchEventKind::Rename && !is_tpl && !from_is_tpl) {
        return;
      }
      let (canon, prev_canon) = if is_file {
        let (cur, prev, needs_refresh, is_miss_refresh) = {
          let state = lock::read(&canon_root);
          let is_root_anc = |p: &Path| (!p.as_os_str().is_empty() && raw_root.starts_with(p)) || state.cur.as_deref() == Some(p) || state.prev.as_deref() == Some(p);
          let is_root_or_ancestor = is_root_anc(&path) || from_path.as_deref().is_some_and(is_root_anc);
          let in_known = |p: &Path| p.starts_with(&raw_root) || state.cur.as_deref().is_some_and(|c| p.starts_with(c));
          let in_known_root = in_known(&path) && from_path.as_deref().is_none_or(in_known);
          let is_miss_refresh =
            state.initialized && !is_root_or_ancestor && !in_known_root && state.cur.is_some() && state.last_miss_refresh.is_none_or(|last| last.elapsed() >= CANON_MISS_REFRESH_COOLDOWN);
          let needs_refresh = !state.initialized || is_root_or_ancestor || is_miss_refresh;
          (state.cur.clone(), state.prev.clone(), needs_refresh, is_miss_refresh)
        };
        if needs_refresh {
          let fresh: Option<Arc<Path>> = canonicalize_distinct(&raw_root).map(Arc::from);
          let mut state = lock::write(&canon_root);
          if !state.initialized {
            state.initialized = true;
            state.cur = fresh;
          } else if fresh != state.cur {
            state.prev = state.cur.take();
            state.cur = fresh;
          }
          if is_miss_refresh {
            state.last_miss_refresh = Some(Instant::now());
          }
          (state.cur.clone(), state.prev.clone())
        } else {
          (cur, prev)
        }
      } else {
        (None, None)
      };
      let (canon_ref, prev_ref) = (canon.as_deref(), prev_canon.as_deref().filter(|p| Some(*p) != canon.as_deref()));
      let resolve_keys = |p: &Path| {
        let is_root = p == raw_root || canon_ref == Some(p) || prev_ref == Some(p);
        let rel_path = canon_ref
          .and_then(|c| p.strip_prefix(c).ok())
          .or_else(|| p.strip_prefix(&raw_root).ok())
          .or_else(|| prev_ref.and_then(|pr| p.strip_prefix(pr).ok()))
          .map(normalize_path)
          .filter(|rp| !rp.as_os_str().is_empty());
        let alt_raw = rel_path.as_deref().filter(|_| !p.starts_with(&raw_root)).map(|rp| normalize_path(&raw_root.join(rp)));
        let alt_canon = canon_ref.zip(rel_path.as_deref()).filter(|(c, _)| !p.starts_with(c)).map(|(c, rp)| normalize_path(&c.join(rp)));
        (is_root, rel_path, alt_raw, alt_canon)
      };
      let (is_root, rel_path, alt_raw, alt_canon) = resolve_keys(&path);
      let dst_in_root = !root_confined || is_root || rel_path.is_some();
      let from_resolved = from_path.as_deref().map(resolve_keys);
      let from_in_root = from_resolved.as_ref().is_some_and(|(fr, rel, _, _)| !root_confined || *fr || rel.is_some());
      if !dst_in_root && !from_in_root {
        return;
      }
      let (keys, root_keys) = ([Some(path.as_path()), alt_raw.as_deref(), alt_canon.as_deref(), rel_path.as_deref()], [Some(raw_root.as_path()), canon_ref, prev_ref]);
      let from_keys = from_path.as_deref().zip(from_resolved.as_ref()).map(|(fp, (_, rel, ar, ac))| [Some(fp), ar.as_deref(), ac.as_deref(), rel.as_deref()]);
      let inv = match ev.kind {
        WatchEventKind::RemoveDir | WatchEventKind::Any | WatchEventKind::CreateDir if is_root => {
          if ev.kind == WatchEventKind::RemoveDir || evict_on_modify {
            TemplateCache::apply_watch_evict(&cache, WatchEvict::Dir { prefixes: &root_keys, include_relative: true, check_first: false, non_empty: false })
          } else {
            Some(Vec::new())
          }
        }
        WatchEventKind::RemoveDir => TemplateCache::apply_watch_evict(&cache, WatchEvict::Dir { prefixes: &keys, include_relative: false, check_first: false, non_empty: false }),
        WatchEventKind::RenameDir => {
          let mut evicted = Vec::new();
          if from_in_root && let Some(ref fkeys) = from_keys {
            let from_is_root = from_resolved.as_ref().is_some_and(|(fr, _, _, _)| *fr);
            let evict = if from_is_root {
              WatchEvict::Dir { prefixes: &root_keys, include_relative: true, check_first: false, non_empty: false }
            } else {
              WatchEvict::Dir { prefixes: fkeys, include_relative: false, check_first: false, non_empty: false }
            };
            if let Some(ids) = TemplateCache::apply_watch_evict(&cache, evict) {
              evicted.extend(ids);
            }
          }
          if dst_in_root && evict_on_modify {
            let evict = if is_root {
              WatchEvict::Dir { prefixes: &root_keys, include_relative: true, check_first: false, non_empty: false }
            } else {
              WatchEvict::Dir { prefixes: &keys, include_relative: false, check_first: true, non_empty: false }
            };
            if let Some(ids) = TemplateCache::apply_watch_evict(&cache, evict) {
              evicted.extend(ids);
            }
          }
          Some(evicted)
        }
        WatchEventKind::Rename => {
          let mut evicted = Vec::new();
          if from_in_root
            && from_is_tpl
            && let Some(ref fkeys) = from_keys
            && let Some(ids) = TemplateCache::apply_watch_evict(&cache, WatchEvict::Paths(fkeys))
          {
            evicted.extend(ids);
          }
          if dst_in_root
            && is_tpl
            && evict_on_modify
            && let Some(ids) = TemplateCache::apply_watch_evict(&cache, WatchEvict::Paths(&keys))
          {
            evicted.extend(ids);
          }
          Some(evicted)
        }
        WatchEventKind::Any if is_tpl => Some(if evict_on_modify {
          TemplateCache::apply_watch_evict(&cache, WatchEvict::Dir { prefixes: &keys, include_relative: false, check_first: true, non_empty: false }).unwrap_or_default()
        } else {
          Vec::new()
        }),
        WatchEventKind::Remove | WatchEventKind::Create | WatchEventKind::Modify if is_tpl => {
          if ev.kind == WatchEventKind::Remove || evict_on_modify {
            TemplateCache::apply_watch_evict(&cache, WatchEvict::Paths(&keys))
          } else {
            Some(Vec::new())
          }
        }
        WatchEventKind::CreateDir | WatchEventKind::Any => {
          if evict_on_modify {
            TemplateCache::apply_watch_evict(&cache, WatchEvict::Dir { prefixes: &keys, include_relative: false, check_first: true, non_empty: ev.kind == WatchEventKind::Any })
          } else {
            Some(Vec::new())
          }
        }
        _ => None,
      };
      let inv_path = if (!dst_in_root && from_in_root) || (ev.kind == WatchEventKind::Rename && !is_tpl && from_is_tpl) { from_path.unwrap_or(path) } else { path };
      inv.zip(on_inv.as_ref()).into_iter().for_each(|(invalidated, l)| l(TemplateWatchInvalidation { path: inv_path.clone(), kind: ev.kind, invalidated }));
    });
    Self { watcher, unsub: Mutex::new(Some(unsub)), owns_watcher }
  }
  pub fn dispose(&self) {
    lock::lock(&self.unsub).take().into_iter().for_each(|u| u());
    self.owns_watcher.then(|| self.watcher.dispose());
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

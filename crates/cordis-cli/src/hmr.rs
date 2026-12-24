//! CLI-only WASM/CSS hot module reload (HMR) watcher and HTTP control server.

pub use crate::decl::build_types::DEFAULT_IGNORED_WATCH_DIRS;
use std::fmt;

pub use watcher::WasmHmr;

use std::path::PathBuf;
use std::time::Duration;

use cordis_fs::FsError;
use cordis_package_wasm::WasmHostError;
use serde::{Deserialize, Serialize};

pub use cordis_package_wasm::{decode_postcard, encode_postcard, is_forbidden_native_extension, is_wasm_path};

pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(50);
pub const DEFAULT_MAX_WAIT: Duration = Duration::from_millis(250);
pub const DEFAULT_MAX_PENDING: usize = 256;
pub const DEFAULT_CHANNEL_CAPACITY: usize = 256;

pub fn is_css_path(path: &str) -> bool {
  let clean = path.split(['#', '?']).next().unwrap_or(path).trim();
  let name = clean.rsplit(['/', '\\']).next().unwrap_or(clean).as_bytes();
  !clean.ends_with(['/', '\\']) && name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(b".css")
}

#[derive(Debug, Clone)]
pub struct HmrConfig {
  pub debounce: Duration,
  pub max_wait: Duration,
  pub max_pending: usize,
  pub channel_capacity: usize,
}

impl Default for HmrConfig {
  fn default() -> Self {
    Self { debounce: DEFAULT_DEBOUNCE, max_wait: DEFAULT_MAX_WAIT, max_pending: DEFAULT_MAX_PENDING, channel_capacity: DEFAULT_CHANNEL_CAPACITY }
  }
}

#[derive(Debug)]
pub enum HmrError {
  ForbiddenNativeExtension(PathBuf),
  Fs(FsError),
  WasmHost(WasmHostError),
  Invalid(String),
}

impl fmt::Display for HmrError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::ForbiddenNativeExtension(p) => write!(f, "forbidden native ext: {}", p.display()),
      Self::Fs(e) => write!(f, "fs error: {e}"),
      Self::WasmHost(e) => write!(f, "wasm host error: {e}"),
      Self::Invalid(msg) => f.write_str(msg),
    }
  }
}

impl std::error::Error for HmrError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadErrorPhase {
  Compile,
  SettleRollback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadError {
  pub phase: ReloadErrorPhase,
  pub plugin_name: String,
  pub path: String,
  pub message: String,
  #[serde(default)]
  pub fiber_ids: Vec<u64>,
}

impl fmt::Display for ReloadError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "[{:?}:{}] {}", self.phase, self.plugin_name, self.message)
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReloadEvent {
  Connected { latest_seq: u64 },
  FullReload { reason: String },
  Reloaded { path: String, plugin_name: String, replaced_fibers: usize },
  Failed { path: String, error: ReloadError },
  Skipped { path: String, reason: String },
  Custom { event: String, payload: String },
  CssUpdated { path: String, href: String, timestamp_ms: u64 },
}

impl ReloadEvent {
  pub const fn event_type(&self) -> &'static str {
    match self {
      Self::Connected { .. } => "connected",
      Self::FullReload { .. } => "full-reload",
      Self::Reloaded { .. } => "reloaded",
      Self::Failed { .. } => "failed",
      Self::Skipped { .. } => "skipped",
      Self::Custom { .. } => "custom",
      Self::CssUpdated { .. } => "css-update",
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmrEventEnvelope {
  pub seq: u64,
  pub timestamp_ms: u64,
  pub event: ReloadEvent,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmrReloadRequest {
  pub paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HmrReloadResponse {
  pub results: Vec<ReloadEvent>,
}

pub mod watcher {
  use std::collections::{HashMap, HashSet};
  use std::path::{Path, PathBuf};
  use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
  use std::sync::{Arc, Mutex, Weak};

  use cordis_core::lock::lock;
  use cordis_core::{Component, Context, FiberSnapshot};
  use cordis_fs::{Fs, PathInput, WatchFilter, WatchOptions, Watcher};
  use cordis_integrity::{Blake3Hash, blake3_hash};
  use cordis_package_wasm::{CompileOptions, ComponentOptions, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmSource, wasm_signature_sidecar_path};
  use futures_util::future::join_all;
  use tokio::sync::{Mutex as AsyncMutex, broadcast, mpsc};
  use tokio::task::JoinHandle;

  use super::{DEFAULT_IGNORED_WATCH_DIRS, HmrConfig, HmrError, HmrEventEnvelope, ReloadError, ReloadErrorPhase, ReloadEvent, is_css_path, is_forbidden_native_extension, is_wasm_path};
  use crate::decl::debouncer::{WatchDebouncer, run_debounced_channel_loop};
  use cordis_core::now_epoch_ms;
  use cordis_fs::non_empty_parent;

  const MAX_SIG_SIDECAR_BYTES: usize = 256 * 1024;

  #[derive(Clone)]
  struct Entry {
    component: Component,
    manifest: Arc<WasmPluginManifest>,
    observer: Option<WasmPluginObserver>,
    digest: Blake3Hash,
    sig_digest: Option<Blake3Hash>,
    manifest_digest: Option<Blake3Hash>,
    reload_context: Option<crate::decl::decl::WasmDeclReloadContext>,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Hash)]
  enum Change {
    Wasm(PathBuf),
    WasmSig(PathBuf),
    WasmManifest(PathBuf),
    Css(PathBuf, String),
    #[cfg(feature = "template")]
    Template(PathBuf),
  }

  type Binding = (Arc<Watcher>, Box<dyn FnOnce() + Send>);
  type DebounceSlot = (mpsc::Sender<Change>, Arc<AtomicBool>, JoinHandle<()>);

  #[cfg(feature = "template")]
  type TemplateCacheArc = Arc<std::sync::RwLock<cordis_template::TemplateCache>>;

  #[cfg(feature = "template")]
  struct TrackedTemplateCache {
    cache: TemplateCacheArc,
    registry_refs: usize,
    watchers: HashMap<usize, cordis_template::TemplateWatcher>,
  }

  #[cfg(feature = "template")]
  fn normalize_watch_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
      if !matches!(comp, std::path::Component::CurDir) {
        out.push(comp);
      }
    }
    out
  }

  #[cfg(feature = "template")]
  fn watcher_roots(watcher: &Watcher) -> (PathBuf, PathBuf) {
    match watcher.url().to_file_path() {
      Ok(p) => {
        let raw = normalize_watch_path(&p);
        let canonical = std::fs::canonicalize(&raw).map(|c| normalize_watch_path(&c)).unwrap_or_else(|_| raw.clone());
        (raw, canonical)
      }
      Err(()) => {
        let raw = normalize_watch_path(&PathBuf::from(watcher.url().path()));
        (raw.clone(), raw)
      }
    }
  }

  struct Inner {
    ctx: Context,
    loader: WasmPluginLoader,
    config: HmrConfig,
    plugins: Mutex<HashMap<PathBuf, Entry>>,
    reload_lock: AsyncMutex<()>,
    events_tx: broadcast::Sender<HmrEventEnvelope>,
    next_seq: AtomicU64,
    watches: Mutex<Vec<Binding>>,
    #[cfg(feature = "template")]
    template_caches: Mutex<HashMap<usize, TrackedTemplateCache>>,
    #[cfg(feature = "template")]
    template_registry_unsubs: Mutex<HashMap<usize, Box<dyn FnOnce() + Send>>>,
    debounce: Mutex<Option<DebounceSlot>>,
  }

  impl Drop for Inner {
    fn drop(&mut self) {
      self.dispose();
    }
  }

  impl Inner {
    fn dispose(&self) {
      #[cfg(feature = "template")]
      {
        let reg_unsubs = std::mem::take(&mut *lock(&self.template_registry_unsubs));
        for (_, unsub) in reg_unsubs {
          unsub();
        }
        let drained = std::mem::take(&mut *lock(&self.template_caches));
        for (_, entry) in drained {
          for (_, tw) in entry.watchers {
            tw.dispose();
          }
        }
      }
      let watches = std::mem::take(&mut *lock(&self.watches));
      for (w, unsub) in watches {
        unsub();
        w.dispose();
      }
      if let Some((_, _, t)) = lock(&self.debounce).take() {
        t.abort();
      }
    }
  }

  #[derive(Clone)]
  pub struct WasmHmr {
    inner: Arc<Inner>,
  }

  impl WasmHmr {
    pub fn new(ctx: Context, loader: WasmPluginLoader, config: HmrConfig) -> Self {
      let (events_tx, _) = broadcast::channel(config.channel_capacity.max(1));
      Self {
        inner: Arc::new(Inner {
          ctx,
          loader,
          config,
          plugins: Mutex::new(HashMap::new()),
          reload_lock: AsyncMutex::new(()),
          events_tx,
          next_seq: AtomicU64::new(0),
          watches: Mutex::new(Vec::new()),
          #[cfg(feature = "template")]
          template_caches: Mutex::new(HashMap::new()),
          #[cfg(feature = "template")]
          template_registry_unsubs: Mutex::new(HashMap::new()),
          debounce: Mutex::new(None),
        }),
      }
    }

    pub fn with_defaults(ctx: Context, loader: WasmPluginLoader) -> Self {
      Self::new(ctx, loader, HmrConfig::default())
    }

    pub fn dispose(&self) {
      self.inner.dispose();
    }

    pub fn subscribe(&self) -> broadcast::Receiver<HmrEventEnvelope> {
      self.inner.events_tx.subscribe()
    }

    pub fn latest_seq(&self) -> u64 {
      self.inner.next_seq.load(Ordering::Relaxed)
    }

    pub fn register(&self, path: impl AsRef<Path>, component: Component, manifest: WasmPluginManifest, observer: Option<WasmPluginObserver>) -> Result<PathBuf, HmrError> {
      self.register_with_reload_context(path, component, manifest, observer, None)
    }

    pub fn register_with_reload_context(
      &self, path: impl AsRef<Path>, component: Component, manifest: WasmPluginManifest, observer: Option<WasmPluginObserver>, reload_context: Option<crate::decl::decl::WasmDeclReloadContext>,
    ) -> Result<PathBuf, HmrError> {
      let p = path.as_ref();
      let s = p.to_string_lossy();
      if is_forbidden_native_extension(&s) {
        return Err(HmrError::ForbiddenNativeExtension(p.to_path_buf()));
      }
      if !is_wasm_path(&s) {
        return Err(HmrError::Invalid(format!("only .wasm: {}", p.display())));
      }
      let l = &self.inner.loader;
      manifest.validate().map_err(HmrError::WasmHost)?;
      let limits = l.resolve_manifest_limits(&manifest).map_err(HmrError::WasmHost)?;
      l.resolve_manifest_wasi_policy(&manifest).map_err(HmrError::WasmHost)?;
      l.resolve_manifest_fs_root(&manifest).map_err(HmrError::WasmHost)?;
      let mut map = lock(&self.inner.plugins);
      let key = map.get_key_value(p).map_or_else(|| canon(p), |(k, _)| k.clone());
      let digest = hash_bounded_file(&key, limits.max_wasm_module_bytes).unwrap_or(Blake3Hash::ZERO);
      let sig_digest = hash_sidecar(&key);
      let manifest_digest = hash_manifest_sidecar(&key);
      map.insert(key.clone(), Entry { component, manifest: Arc::new(manifest), observer, digest, sig_digest, manifest_digest, reload_context });
      Ok(key)
    }

    pub fn unregister(&self, path: impl AsRef<Path>) -> bool {
      let p = path.as_ref();
      let mut m = lock(&self.inner.plugins);
      m.remove(p).is_some() || m.remove(&canon(p)).is_some()
    }

    pub fn get_component(&self, path: impl AsRef<Path>) -> Option<Component> {
      self.find(path.as_ref()).map(|(_, e)| e.component)
    }

    pub fn latest_observer(&self, path: impl AsRef<Path>) -> Option<WasmPluginObserver> {
      self.find(path.as_ref()).and_then(|(_, e)| e.observer)
    }

    pub fn manifest(&self, path: impl AsRef<Path>) -> Option<Arc<WasmPluginManifest>> {
      self.find(path.as_ref()).map(|(_, e)| e.manifest)
    }

    fn find(&self, p: &Path) -> Option<(PathBuf, Entry)> {
      let m = lock(&self.inner.plugins);
      m.get_key_value(p).or_else(|| m.get_key_value(&canon(p))).map(|(k, v)| (k.clone(), v.clone()))
    }

    pub fn publish_event(&self, event: ReloadEvent) -> HmrEventEnvelope {
      let seq = self.inner.next_seq.fetch_add(1, Ordering::Relaxed) + 1;
      let env = HmrEventEnvelope { seq, timestamp_ms: now_epoch_ms(), event };
      let _ = self.inner.events_tx.send(env.clone());
      env
    }

    pub fn publish_custom_event(&self, event: impl Into<String>, payload: impl Into<String>) -> Result<HmrEventEnvelope, HmrError> {
      let (event, payload) = (event.into(), payload.into());
      let ok = !event.is_empty() && event.len() <= 128 && event.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'));
      if !ok || payload.len() > 64 * 1024 {
        return Err(HmrError::Invalid(format!("invalid custom event: {event:?}")));
      }
      Ok(self.publish_event(ReloadEvent::Custom { event, payload }))
    }

    fn ensure_debounce_sender(&self) -> (mpsc::Sender<Change>, Arc<AtomicBool>) {
      let mut slot = lock(&self.inner.debounce);
      match slot.as_ref() {
        Some((tx, ov, t)) if !t.is_finished() && !tx.is_closed() => (tx.clone(), Arc::clone(ov)),
        _ => {
          let cap = self.inner.config.channel_capacity.max(1);
          let (tx, rx) = mpsc::channel(cap);
          let ov = Arc::new(AtomicBool::new(false));
          let t = tokio::spawn(debounce_loop(Arc::downgrade(&self.inner), rx, Arc::clone(&ov), self.inner.config.clone()));
          *slot = Some((tx.clone(), Arc::clone(&ov), t));
          (tx, ov)
        }
      }
    }

    pub fn watch_dir(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
      let input = dir.into();
      let root = fs.resolve(input.clone()).ok().filter(|u| u.scheme() == "file").and_then(|u| u.to_file_path().ok()).map(|p| canon(&p));
      let filter = WatchFilter::Predicate(Arc::new(|rel: &str, is_dir: bool| {
        let norm = rel.replace('\\', "/");
        let t = norm.trim_start_matches("./").trim_start_matches('/');
        if t.split('/').any(|seg| DEFAULT_IGNORED_WATCH_DIRS.contains(&seg)) {
          return false;
        }
        if is_dir {
          return true;
        }
        if t.is_empty() {
          return false;
        }
        #[cfg(feature = "template")]
        if cordis_template::is_template_path(Path::new(t)) {
          return true;
        }
        is_css_path(t) || is_wasm_path(t) || t.strip_suffix(".sig").or_else(|| t.strip_suffix(".SIG")).is_some_and(is_wasm_path) || t.rsplit('/').next().and_then(sidecar_manifest_wasm_name).is_some()
      }));
      let debounce_ms = u64::try_from(self.inner.config.debounce.as_millis()).unwrap_or(u64::MAX);
      let fs_debounce_ms = (debounce_ms / 4).clamp(10, 40).min(debounce_ms.max(1));
      let opts = WatchOptions { filter: Some(filter), debounce_ms: Some(fs_debounce_ms) };
      let watcher = fs.watch_with(input, opts).map_err(HmrError::Fs)?;
      let (tx, overflow) = self.ensure_debounce_sender();
      let weak = Arc::downgrade(&self.inner);
      let unsub = watcher.on_change(move |url| {
        let Some(inner) = weak.upgrade() else { return };
        if url.scheme() != "file" {
          WasmHmr { inner }.publish_event(ReloadEvent::Skipped { path: url.to_string(), reason: "non-file:// URL".into() });
          return;
        }
        let Ok(mut p) = url.to_file_path() else {
          return;
        };
        let mut is_sig = false;
        let mut is_manifest = false;
        if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
          if let Some(stem) = fname.strip_suffix(".sig").or_else(|| fname.strip_suffix(".SIG")).filter(|s| is_wasm_path(s)) {
            p = p.with_file_name(stem);
            is_sig = true;
          } else if let Some(wasm_name) = sidecar_manifest_wasm_name(fname) {
            p = p.with_file_name(wasm_name);
            is_manifest = true;
          }
        }
        let c = canon(&p);
        let ch = if is_css_path(&c.to_string_lossy()) {
          let rel = root.as_deref().and_then(|r| c.strip_prefix(r).ok()).unwrap_or_else(|| c.file_name().map(Path::new).unwrap_or(&c));
          let href = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
          Change::Css(c, href)
        } else if is_sig {
          Change::WasmSig(c)
        } else if is_manifest {
          Change::WasmManifest(c)
        } else if is_wasm_path(&c.to_string_lossy()) {
          Change::Wasm(c)
        } else {
          return;
        };
        if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(ch) {
          overflow.store(true, Ordering::Release);
        }
      });
      lock(&self.inner.watches).push((Arc::clone(&watcher), unsub));
      #[cfg(feature = "template")]
      {
        if let Some(tpl_svc) = self.inner.ctx.get_service::<cordis_template::TemplateService>() {
          self.attach_template_watcher(Arc::clone(&watcher), tpl_svc.cache());
        }
        self.attach_existing_template_caches_to_watcher(&watcher);
      }
      Ok(watcher)
    }

    #[cfg(feature = "template")]
    fn template_invalidation_listener(&self, watcher: &Watcher) -> cordis_template::InvalidationListener {
      let (tx, overflow) = self.ensure_debounce_sender();
      let (raw_root, canonical_root) = watcher_roots(watcher);
      Arc::new(move |inv| {
        let norm_path = normalize_watch_path(&inv.path);
        let rel = norm_path.strip_prefix(&canonical_root).or_else(|_| norm_path.strip_prefix(&raw_root)).unwrap_or(&norm_path);
        if rel.components().any(|c| c.as_os_str().to_str().is_some_and(|s| DEFAULT_IGNORED_WATCH_DIRS.contains(&s))) {
          return;
        }
        if inv.invalidated.is_empty() && !cordis_template::is_template_path(&inv.path) {
          return;
        }
        if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(Change::Template(inv.path)) {
          overflow.store(true, Ordering::Release);
        }
      })
    }

    #[cfg(feature = "template")]
    fn insert_template_watcher_into_tracked(&self, cache_key: usize, watcher: &Arc<Watcher>, cache: TemplateCacheArc, stale: &mut Vec<cordis_template::TemplateWatcher>) {
      let watcher_key = Arc::as_ptr(watcher) as usize;
      let tw = cordis_template::TemplateWatcher::attach(Arc::clone(watcher), cache, Some(self.template_invalidation_listener(watcher)));
      let mut map = lock(&self.inner.template_caches);
      if let Some(entry) = map.get_mut(&cache_key) {
        if let Some(prev) = entry.watchers.insert(watcher_key, tw) {
          stale.push(prev);
        }
      } else {
        stale.push(tw);
      }
    }

    #[cfg(feature = "template")]
    fn attach_template_watchers(&self, items: impl IntoIterator<Item = (usize, Arc<Watcher>, TemplateCacheArc)>) {
      let mut stale = Vec::new();
      for (cache_key, watcher, cache) in items {
        self.insert_template_watcher_into_tracked(cache_key, &watcher, cache, &mut stale);
      }
      for tw in stale {
        tw.dispose();
      }
    }

    #[cfg(feature = "template")]
    fn attach_existing_template_caches_to_watcher(&self, watcher: &Arc<Watcher>) {
      let watcher_key = Arc::as_ptr(watcher) as usize;
      let caches: Vec<(usize, TemplateCacheArc)> = {
        let map = lock(&self.inner.template_caches);
        map.iter().filter(|(_, entry)| !entry.watchers.contains_key(&watcher_key)).map(|(&k, entry)| (k, Arc::clone(&entry.cache))).collect()
      };
      self.attach_template_watchers(caches.into_iter().map(|(cache_key, cache)| (cache_key, Arc::clone(watcher), cache)));
    }

    #[cfg(feature = "template")]
    fn on_template_cache_added(&self, cache: TemplateCacheArc) {
      let cache_key = Arc::as_ptr(&cache) as usize;
      let needs_attach = {
        let mut map = lock(&self.inner.template_caches);
        if let Some(entry) = map.get_mut(&cache_key) {
          let was_zero = entry.registry_refs == 0;
          entry.registry_refs = entry.registry_refs.saturating_add(1);
          was_zero
        } else {
          map.insert(cache_key, TrackedTemplateCache { cache: Arc::clone(&cache), registry_refs: 1, watchers: HashMap::new() });
          true
        }
      };
      if !needs_attach {
        return;
      }
      let existing_keys: HashSet<usize> = lock(&self.inner.template_caches).get(&cache_key).map(|e| e.watchers.keys().copied().collect()).unwrap_or_default();
      let watchers: Vec<Arc<Watcher>> = lock(&self.inner.watches).iter().filter(|(w, _)| !existing_keys.contains(&(Arc::as_ptr(w) as usize))).map(|(w, _)| Arc::clone(w)).collect();
      self.attach_template_watchers(watchers.into_iter().map(|watcher| (cache_key, watcher, Arc::clone(&cache))));
    }

    #[cfg(feature = "template")]
    fn on_template_cache_removed(&self, cache: TemplateCacheArc) {
      let cache_key = Arc::as_ptr(&cache) as usize;
      let to_dispose = {
        let mut map = lock(&self.inner.template_caches);
        match map.get_mut(&cache_key) {
          Some(entry) if entry.registry_refs > 1 => {
            entry.registry_refs -= 1;
            Vec::new()
          }
          Some(entry) if entry.registry_refs == 1 => map.remove(&cache_key).map(|e| e.watchers.into_values().collect::<Vec<_>>()).unwrap_or_default(),
          _ => Vec::new(),
        }
      };
      for tw in to_dispose {
        tw.dispose();
      }
    }

    #[cfg(feature = "template")]
    pub fn bind_template_registry(&self, registry: &crate::decl::template_registry::TemplateServiceRegistry) {
      let reg_key = registry.identity_key();
      if lock(&self.inner.template_registry_unsubs).contains_key(&reg_key) {
        return;
      }
      let weak = Arc::downgrade(&self.inner);
      let (initial, unsub) = registry.subscribe(move |ev| {
        let Some(inner) = weak.upgrade() else { return };
        let hmr = WasmHmr { inner };
        match ev {
          crate::decl::template_registry::TemplateServiceEvent::Added(svc) => hmr.on_template_cache_added(svc.cache()),
          crate::decl::template_registry::TemplateServiceEvent::Removed(svc) => hmr.on_template_cache_removed(svc.cache()),
        }
      });
      let duplicate = {
        let mut unsubs = lock(&self.inner.template_registry_unsubs);
        if let std::collections::hash_map::Entry::Vacant(v) = unsubs.entry(reg_key) {
          v.insert(unsub);
          None
        } else {
          Some(unsub)
        }
      };
      if let Some(unsub) = duplicate {
        unsub();
        return;
      }
      for svc in initial {
        self.on_template_cache_added(svc.cache());
      }
    }

    #[cfg(feature = "template")]
    pub fn attach_template_watcher(&self, watcher: Arc<Watcher>, cache: TemplateCacheArc) {
      let cache_key = Arc::as_ptr(&cache) as usize;
      let watcher_key = Arc::as_ptr(&watcher) as usize;
      {
        let map = lock(&self.inner.template_caches);
        if map.get(&cache_key).is_some_and(|e| e.watchers.contains_key(&watcher_key)) {
          return;
        }
      }
      let tw = cordis_template::TemplateWatcher::attach(Arc::clone(&watcher), Arc::clone(&cache), Some(self.template_invalidation_listener(&watcher)));
      let prev = {
        let mut map = lock(&self.inner.template_caches);
        let entry = map.entry(cache_key).or_insert_with(|| TrackedTemplateCache { cache, registry_refs: 0, watchers: HashMap::new() });
        entry.watchers.insert(watcher_key, tw)
      };
      if let Some(old) = prev {
        old.dispose();
      }
    }

    #[cfg(feature = "template")]
    pub fn attach_child_template_watchers<I>(&self, watcher: &Arc<Watcher>, children: I) -> usize
    where
      I: IntoIterator<Item = cordis_core::Fiber>,
    {
      let root_cache = self.inner.ctx.get_service::<cordis_template::TemplateService>().map(|svc| svc.cache());
      let watcher_key = Arc::as_ptr(watcher) as usize;
      let mut caches: Vec<TemplateCacheArc> = Vec::new();
      for fiber in children {
        if let Some(svc) = fiber.ctx().get_service::<cordis_template::TemplateService>() {
          let cache = svc.cache();
          let already_attached = lock(&self.inner.template_caches).get(&(Arc::as_ptr(&cache) as usize)).is_some_and(|e| e.watchers.contains_key(&watcher_key));
          if already_attached || root_cache.as_ref().is_some_and(|rc| Arc::ptr_eq(rc, &cache)) || caches.iter().any(|c| Arc::ptr_eq(c, &cache)) {
            continue;
          }
          self.attach_template_watcher(Arc::clone(watcher), Arc::clone(&cache));
          caches.push(cache);
        }
      }
      caches.len()
    }

    pub async fn reload_path(&self, path: impl AsRef<Path>) -> ReloadEvent {
      let _g = self.inner.reload_lock.lock().await;
      let ev = self.reload_one(path.as_ref(), false).await;
      self.publish_event(ev).event
    }

    pub async fn reload_paths(&self, paths: &[String]) -> Vec<ReloadEvent> {
      let _g = self.inner.reload_lock.lock().await;
      let targets = if paths.is_empty() {
        let mut ks: Vec<_> = lock(&self.inner.plugins).keys().cloned().collect();
        ks.sort();
        ks
      } else {
        paths.iter().map(PathBuf::from).collect()
      };
      let (mut seen, mut out) = (HashSet::new(), Vec::with_capacity(targets.len()));
      for raw in targets {
        let ev = if !seen.insert(canon(&raw)) { ReloadEvent::Skipped { path: raw.to_string_lossy().into_owned(), reason: "duplicate".into() } } else { self.reload_one(&raw, false).await };
        out.push(self.publish_event(ev).event);
      }
      out
    }

    async fn reload_one(&self, raw: &Path, skip_unchanged: bool) -> ReloadEvent {
      let s = raw.to_string_lossy().into_owned();
      if is_forbidden_native_extension(&s) || !is_wasm_path(&s) {
        return ReloadEvent::Skipped { path: s, reason: "non-.wasm or forbidden ext".into() };
      }
      let Some((key, e)) = self.find(raw) else {
        return ReloadEvent::Skipped { path: s, reason: "not registered".into() };
      };
      let pstr = key.to_string_lossy().into_owned();
      let (loader, comps) = (&self.inner.loader, self.inner.ctx.components());
      let fallback_name = {
        let n = e.manifest.name.trim();
        if n.is_empty() { "wasm-plugin" } else { n }.to_owned()
      };
      let prep_key = key.clone();
      let prep_loader = loader.clone();
      let prep_fallback = fallback_name.clone();
      let prep_rc = e.reload_context.clone();
      let prep_manifest = Arc::clone(&e.manifest);
      let prep_res = tokio::task::spawn_blocking(move || {
        let cur_sig_digest = hash_sidecar(&prep_key);
        let cur_manifest_digest = hash_manifest_sidecar(&prep_key);
        let sidecar_base = non_empty_parent(&prep_key);
        let resolved = if let Some(ref rc) = prep_rc {
          crate::decl::decl::resolve_wasm_manifest_for_path(&prep_key, &prep_fallback, &rc.decl, rc.base_dir.as_deref().or(sidecar_base), Some(&prep_loader), rc.preloaded_manifest.as_ref())
            .map(Arc::new)
            .map_err(|er| format!("{}: {}", er.0, er.1))
        } else {
          match crate::decl::decl::load_confined_sidecar_manifest(&prep_key, sidecar_base) {
            Ok(Some((_, loaded))) => prep_loader
              .resolve_manifest_limits(&loaded)
              .and_then(|_| prep_loader.resolve_manifest_wasi_policy(&loaded))
              .and_then(|_| prep_loader.resolve_manifest_fs_root(&loaded))
              .map(|_| Arc::new(loaded))
              .map_err(|er| er.to_string()),
            Ok(None) => Ok(prep_manifest),
            Err(er) => Err(er),
          }
        };
        (cur_sig_digest, cur_manifest_digest, resolved)
      })
      .await;
      let (cur_sig_digest, cur_manifest_digest, resolved_manifest) = match prep_res {
        Ok(tuple) => tuple,
        Err(join_err) => {
          return ReloadEvent::Failed {
            path: pstr.clone(),
            error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: fallback_name, path: pstr, message: format!("reload preparation task failed: {join_err}"), fiber_ids: vec![] },
          };
        }
      };
      let sig_unchanged = cur_sig_digest == e.sig_digest;
      let manifest_unchanged = cur_manifest_digest == e.manifest_digest;
      let manifest_err = |message: String| -> ReloadEvent {
        if !manifest_unchanged && let Some(slot) = lock(&self.inner.plugins).get_mut(&key) {
          slot.manifest_digest = Some(Blake3Hash::ZERO);
        }
        ReloadEvent::Failed { path: pstr.clone(), error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: fallback_name.clone(), path: pstr.clone(), message, fiber_ids: vec![] } }
      };
      let effective_manifest = match resolved_manifest {
        Ok(m) => m,
        Err(er) => return manifest_err(er),
      };
      let n = effective_manifest.name.trim();
      let name = if n.is_empty() { fallback_name } else { n.to_owned() };
      let err = |phase, message, fiber_ids| ReloadEvent::Failed { path: pstr.clone(), error: ReloadError { phase, plugin_name: name.clone(), path: pstr.clone(), message, fiber_ids } };
      let skip = (skip_unchanged && sig_unchanged && manifest_unchanged && e.digest != Blake3Hash::ZERO).then_some(e.digest);
      let comp = match loader.compile(WasmSource::File(key.clone()), CompileOptions { manifest: Some((*effective_manifest).clone()), skip_if_digest: skip, ..CompileOptions::default() }).await {
        Ok(Some(c)) => c,
        Ok(None) => return ReloadEvent::Skipped { path: pstr, reason: "artifact digest unchanged".into() },
        Err(er) => {
          if (!sig_unchanged || !manifest_unchanged)
            && let Some(slot) = lock(&self.inner.plugins).get_mut(&key)
          {
            if !sig_unchanged {
              slot.sig_digest = Some(Blake3Hash::ZERO);
            }
            if !manifest_unchanged {
              slot.manifest_digest = Some(Blake3Hash::ZERO);
            }
          }
          return err(ReloadErrorPhase::Compile, er.to_string(), vec![]);
        }
      };
      let digest = comp.digest();
      let obs = e.observer.as_ref().map(|_| WasmPluginObserver::new());
      let new_comp = match loader.into_component(comp, ComponentOptions { manifest: Some((*effective_manifest).clone()), observer: obs.clone(), ..ComponentOptions::default() }) {
        Ok(nc) => {
          let new_inject = match &e.reload_context {
            Some(rc) => crate::decl::decl::merge_component_inject(&loader.resolve_manifest_inject(&effective_manifest), rc.decl_inject.clone()),
            None => crate::decl::decl::merge_component_inject(nc.inject_deps(), e.component.inject_deps().clone()),
          };
          nc.with_inject(new_inject)
        }
        Err(er) => return err(ReloadErrorPhase::Compile, er.to_string(), vec![]),
      };
      if let Err(er) = comps.try_replace(&e.component, new_comp.clone()) {
        return err(ReloadErrorPhase::Compile, er.to_string(), vec![]);
      }
      let fibers = comps.get(&new_comp).map(|r| r.fibers()).unwrap_or_default();
      let snaps = join_all(fibers.iter().map(|f| f.settle())).await;
      let (mut ids, mut msgs) = (Vec::new(), Vec::new());
      for (f, s) in fibers.iter().zip(snaps) {
        if !matches!(s, FiberSnapshot::Active) {
          ids.push(f.id());
          msgs.push(format!("fiber #{}: {s:?}", f.id()));
        }
      }
      if !ids.is_empty() {
        let rest = comps.replace(&new_comp, e.component);
        let _ = join_all(rest.iter().map(|f| f.settle())).await;
        return err(ReloadErrorPhase::SettleRollback, msgs.join("; "), ids);
      }
      if let Some(slot) = lock(&self.inner.plugins).get_mut(&key) {
        (slot.component, slot.manifest, slot.observer, slot.digest, slot.sig_digest, slot.manifest_digest) = (new_comp, effective_manifest, obs, digest, cur_sig_digest, cur_manifest_digest);
      }
      ReloadEvent::Reloaded { path: pstr, plugin_name: name, replaced_fibers: fibers.len() }
    }
  }

  async fn debounce_loop(hmr: Weak<Inner>, rx: mpsc::Receiver<Change>, overflow: Arc<AtomicBool>, cfg: HmrConfig) {
    let deb = WatchDebouncer::with_limits(cfg.debounce, cfg.max_wait, cfg.max_pending);
    run_debounced_channel_loop(rx, overflow, deb, move |batch| {
      let hmr = hmr.clone();
      async move {
        let Some(inner) = hmr.upgrade() else { return false };
        let h = WasmHmr { inner };
        let _g = h.inner.reload_lock.lock().await;
        if batch.overflowed {
          h.publish_event(ReloadEvent::FullReload { reason: "watch queue overflow".into() });
          let mut keys: Vec<PathBuf> = lock(&h.inner.plugins).keys().cloned().collect();
          keys.sort();
          for p in keys {
            let ev = h.reload_one(&p, false).await;
            h.publish_event(ev);
          }
        } else {
          #[cfg(feature = "template")]
          let mut template_paths: Vec<PathBuf> = Vec::new();
          for ch in batch.items {
            match ch {
              Change::Wasm(p) | Change::WasmSig(p) | Change::WasmManifest(p) => {
                let ev = h.reload_one(&p, true).await;
                h.publish_event(ev);
              }
              Change::Css(p, href) => {
                h.publish_event(ReloadEvent::CssUpdated { path: p.to_string_lossy().into_owned(), href, timestamp_ms: now_epoch_ms() });
              }
              #[cfg(feature = "template")]
              Change::Template(p) => template_paths.push(p),
            }
          }
          #[cfg(feature = "template")]
          if !template_paths.is_empty() {
            let reason = if template_paths.len() == 1 {
              format!("template invalidated: {}", template_paths[0].display())
            } else {
              format!("{} templates invalidated (including {})", template_paths.len(), template_paths[0].display())
            };
            h.publish_event(ReloadEvent::FullReload { reason });
          }
        }
        true
      }
    })
    .await;
  }

  fn hash_bounded_file(path: &Path, max_bytes: usize) -> Option<Blake3Hash> {
    let bytes = cordis_fs::read_bounded_bytes(path, max_bytes).ok()?;
    Some(blake3_hash(&bytes))
  }

  fn hash_sidecar(wasm_path: &Path) -> Option<Blake3Hash> {
    hash_bounded_file(&wasm_signature_sidecar_path(wasm_path), MAX_SIG_SIDECAR_BYTES)
  }

  fn hash_manifest_sidecar(wasm_path: &Path) -> Option<Blake3Hash> {
    let sidecar = cordis_package_wasm::find_wasm_sidecar_manifest(wasm_path)?;
    hash_bounded_file(&sidecar, crate::decl::decl::MAX_MANIFEST_FILE_BYTES)
  }

  fn sidecar_manifest_wasm_name(file_name: &str) -> Option<String> {
    const POSTCARD_SFX: &str = ".postcard";
    const MANIFEST_SFX: &str = ".manifest";
    if file_name.len() <= POSTCARD_SFX.len() || !file_name[file_name.len() - POSTCARD_SFX.len()..].eq_ignore_ascii_case(POSTCARD_SFX) {
      return None;
    }
    let stem = &file_name[..file_name.len() - POSTCARD_SFX.len()];
    if is_wasm_path(stem) {
      return Some(stem.to_owned());
    }
    if stem.len() > MANIFEST_SFX.len() && stem[stem.len() - MANIFEST_SFX.len()..].eq_ignore_ascii_case(MANIFEST_SFX) {
      let base = &stem[..stem.len() - MANIFEST_SFX.len()];
      if !base.is_empty() {
        return Some(format!("{base}.wasm"));
      }
    }
    None
  }

  fn canon(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
  }
}

#[cfg(feature = "hmr")]
pub mod http {
  use std::collections::HashMap;
  use std::net::{IpAddr, Ipv4Addr, SocketAddr};
  use std::sync::Arc;

  use cordis_integrity::codec::encode_hex_lower;
  use cordis_integrity::{Blake3Hash, blake3_hash};
  use cordis_server::cookie::{CookieOptions, SameSite, format_set_cookie, parse_cookie_header_into};
  use cordis_server::sse::SseEvent;
  use futures_util::stream;
  use ntex::util::Bytes;
  use ntex::web;
  use tokio::sync::broadcast::error::RecvError;
  use url::{Host, Url};

  use super::watcher::WasmHmr;
  use super::{HmrEventEnvelope, HmrReloadRequest, HmrReloadResponse, ReloadEvent, decode_postcard, encode_postcard};
  const POSTCARD_CONTENT_TYPE: &str = "application/x-postcard";
  use cordis_core::now_epoch_ms;
  use cordis_server::sse::SSE_CONTENT_TYPE;

  pub const HMR_RELOAD_ROUTE: &str = "/hmr/reload";
  pub const HMR_EVENTS_ROUTE: &str = "/hmr/events";
  pub const HMR_CLIENT_ROUTE: &str = "/hmr/client.js";
  pub const HMR_SESSION_COOKIE_NAME: &str = "cordis_hmr_session";
  pub const JS_CONTENT_TYPE: &str = "application/javascript; charset=utf-8";

  pub const fn loopback_bind_addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
  }

  #[derive(Clone)]
  pub struct HmrHttpControl {
    hmr: WasmHmr,
    auth_token: Arc<str>,
    auth_digest: Blake3Hash,
    events_cookie_token: Arc<str>,
    events_cookie_digest: Blake3Hash,
  }

  fn random_hex_token_32() -> String {
    let mut bytes = [0u8; 32];
    if getrandom::fill(&mut bytes).is_ok() {
      return encode_hex_lower(&bytes);
    }
    static FALLBACK_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let mut seed = [0u8; 20];
    seed[..8].copy_from_slice(&FALLBACK_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed).to_le_bytes());
    seed[8..16].copy_from_slice(&now_epoch_ms().to_le_bytes());
    seed[16..20].copy_from_slice(&std::process::id().to_le_bytes());
    blake3_hash(&seed).to_hex()
  }

  impl HmrHttpControl {
    pub fn new(hmr: WasmHmr) -> Self {
      Self::with_token(hmr, random_hex_token_32())
    }

    pub fn with_token(hmr: WasmHmr, token: impl Into<String>) -> Self {
      let token = token.into();
      let auth_digest = blake3_hash(token.as_bytes());
      let events_cookie_token = if token.is_empty() { String::new() } else { random_hex_token_32() };
      let events_cookie_digest = blake3_hash(events_cookie_token.as_bytes());
      Self { hmr, auth_token: Arc::from(token), auth_digest, events_cookie_token: Arc::from(events_cookie_token), events_cookie_digest }
    }

    pub fn auth_token(&self) -> &str {
      &self.auth_token
    }

    pub async fn handle_ntex_request(&self, req: &web::HttpRequest, body: Bytes) -> web::HttpResponse {
      if !is_valid_loopback_request(req) {
        return web::HttpResponse::Forbidden().body("forbidden");
      }
      match (req.method().as_str(), req.path()) {
        ("GET" | "HEAD", HMR_CLIENT_ROUTE) => self.handle_client_js(req, req.method() == "HEAD"),
        ("GET", HMR_EVENTS_ROUTE) if self.has_bearer(req) || self.has_cookie(req) => self.handle_events(req),
        ("POST", HMR_RELOAD_ROUTE) if self.has_bearer(req) => self.handle_reload(req, body).await,
        _ if !self.has_bearer(req) => web::HttpResponse::Unauthorized().body("unauthorized"),
        _ => web::HttpResponse::NotFound().body("not found"),
      }
    }

    fn verify_digest(expected_non_empty: bool, expected_digest: Blake3Hash, tok: &str) -> bool {
      expected_non_empty && !tok.is_empty() && expected_digest == blake3_hash(tok.as_bytes())
    }

    fn has_bearer(&self, req: &web::HttpRequest) -> bool {
      single_hdr(req, "authorization", 4096).is_some_and(|raw| {
        let s = raw.trim();
        s.len() >= 7 && s.is_char_boundary(7) && s[..7].eq_ignore_ascii_case("bearer ") && Self::verify_digest(!self.auth_token.is_empty(), self.auth_digest, s[7..].trim_start())
      })
    }

    fn has_cookie(&self, req: &web::HttpRequest) -> bool {
      let (mut bytes, mut pairs) = (0usize, 0usize);
      let mut cookies = HashMap::new();
      for v in req.headers().get_all("cookie") {
        bytes += v.as_bytes().len();
        let Some(raw) = (bytes <= 4096).then(|| v.to_str().ok()).flatten() else {
          return false;
        };
        pairs += raw.split(';').filter(|s| s.contains('=')).count();
        if pairs > 64 {
          return false;
        }
        parse_cookie_header_into(raw, &mut cookies);
      }
      cookies.get(HMR_SESSION_COOKIE_NAME).is_some_and(|tok| Self::verify_digest(!self.events_cookie_token.is_empty(), self.events_cookie_digest, tok))
    }

    fn handle_client_js(&self, req: &web::HttpRequest, head: bool) -> web::HttpResponse {
      if self.auth_token.is_empty() || self.events_cookie_token.is_empty() {
        return web::HttpResponse::Unauthorized().body("unauthorized");
      }
      let opts = CookieOptions::new().with_path(HMR_EVENTS_ROUTE).with_same_site(SameSite::Strict);
      let Ok(cookie) = format_set_cookie(HMR_SESSION_COOKIE_NAME, &self.events_cookie_token, &opts) else {
        return web::HttpResponse::InternalServerError().body("invalid cookie");
      };
      let mut r = if head { web::HttpResponse::NoContent() } else { web::HttpResponse::Ok() };
      r.set_header("cache-control", "no-store").set_header("set-cookie", cookie);
      if head {
        apply_cors(&mut r, req);
        return r.build();
      }
      r.set_header("content-type", JS_CONTENT_TYPE).body(HMR_CLIENT_JS)
    }

    async fn handle_reload(&self, req: &web::HttpRequest, body: Bytes) -> web::HttpResponse {
      let ct_ok = single_hdr(req, "content-type", 256).and_then(|r| r.split(';').next()).is_some_and(|m| m.trim().eq_ignore_ascii_case(POSTCARD_CONTENT_TYPE));
      if !ct_ok {
        return web::HttpResponse::UnsupportedMediaType().body("requires application/x-postcard");
      }
      let parsed = if body.is_empty() {
        HmrReloadRequest::default()
      } else {
        match decode_postcard::<HmrReloadRequest>(&body) {
          Ok(v) => v,
          Err(e) => return web::HttpResponse::BadRequest().body(e.to_string()),
        }
      };
      let results = self.hmr.reload_paths(&parsed.paths).await;
      web::HttpResponse::Ok().set_header("content-type", POSTCARD_CONTENT_TYPE).body(encode_postcard(&HmrReloadResponse { results }).unwrap_or_default())
    }

    fn handle_events(&self, req: &web::HttpRequest) -> web::HttpResponse {
      let (rx, seq) = (self.hmr.subscribe(), self.hmr.latest_seq());
      let body = stream::unfold((true, rx, seq), |(first, mut rx, mut s)| async move {
        let mk = |seq, event| HmrEventEnvelope { seq, timestamp_ms: now_epoch_ms(), event };
        let env = if first {
          mk(s, ReloadEvent::Connected { latest_seq: s })
        } else {
          match rx.recv().await {
            Ok(env) => {
              s = env.seq;
              env
            }
            Err(RecvError::Lagged(n)) => mk(s, ReloadEvent::FullReload { reason: format!("lagged {n}") }),
            Err(RecvError::Closed) => return None,
          }
        };
        Some((Ok::<Bytes, std::io::Error>(encode_sse(&env)), (false, rx, s)))
      });
      let mut resp = web::HttpResponse::Ok();
      resp.set_header("content-type", SSE_CONTENT_TYPE).set_header("cache-control", "no-cache");
      apply_cors(&mut resp, req);
      resp.streaming(Box::pin(body))
    }

    pub fn configure_ntex(self, cfg: &mut web::ServiceConfig) {
      for (path, route) in [(HMR_CLIENT_ROUTE, web::get()), (HMR_CLIENT_ROUTE, web::head()), (HMR_EVENTS_ROUTE, web::get()), (HMR_RELOAD_ROUTE, web::post())] {
        let c = self.clone();
        cfg.route(
          path,
          route.to(move |req: web::HttpRequest, body: Bytes| {
            let c = c.clone();
            async move { c.handle_ntex_request(&req, body).await }
          }),
        );
      }
    }
  }

  fn apply_cors(resp: &mut web::HttpResponseBuilder, req: &web::HttpRequest) {
    if let Some(o) = single_hdr(req, "origin", 128).map(str::trim).filter(|o| is_loopback(o, false)) {
      resp.set_header("access-control-allow-origin", o).set_header("access-control-allow-credentials", "true").set_header("vary", "Origin");
    }
  }

  fn is_valid_loopback_request(req: &web::HttpRequest) -> bool {
    if !single_hdr(req, "host", 128).is_some_and(|h| {
      let h = h.trim();
      !h.is_empty() && !h.contains(['/', '?', '#', '@', '\\']) && is_loopback(&format!("http://{h}"), false)
    }) {
      return false;
    }
    let allow_ss = matches!((req.method().as_str(), req.path()), ("GET" | "HEAD", HMR_CLIENT_ROUTE) | ("GET", HMR_EVENTS_ROUTE));
    let mut saw_ss = false;
    let mut sfs_count = 0usize;
    for v in req.headers().get_all("sec-fetch-site") {
      sfs_count += 1;
      if sfs_count > 1 {
        return false;
      }
      let Some(t) = (v.as_bytes().len() <= 32).then(|| v.to_str().ok()).flatten() else {
        return false;
      };
      match t.trim().to_ascii_lowercase().as_str() {
        "same-origin" | "none" => {}
        "same-site" if allow_ss => saw_ss = true,
        _ => return false,
      }
    }
    let hdr_ok = [("origin", 128, false), ("referer", 2048, true)]
      .into_iter()
      .all(|(n, max, ap)| req.headers().get_all(n).all(|v| v.as_bytes().len() <= max && v.to_str().is_ok_and(|s| is_loopback(s.trim(), ap))));
    hdr_ok && (!saw_ss || req.headers().contains_key("origin") || req.headers().contains_key("referer"))
  }

  fn is_loopback(raw: &str, allow_path: bool) -> bool {
    let Some(url) = (!raw.contains('\\')).then(|| Url::parse(raw).ok()).flatten() else {
      return false;
    };
    if !matches!(url.scheme(), "http" | "https") || !url.username().is_empty() || url.password().is_some() || url.port() == Some(0) {
      return false;
    }
    let after = raw.get(url.scheme().len() + 3..).unwrap_or("");
    if after.split(['/', '?', '#']).next().unwrap_or("").contains('@') {
      return false;
    }
    let ok = match url.host() {
      Some(Host::Domain(h)) => h.eq_ignore_ascii_case("localhost"),
      Some(Host::Ipv4(Ipv4Addr::LOCALHOST)) => after.starts_with("127.0.0.1"),
      Some(Host::Ipv6(std::net::Ipv6Addr::LOCALHOST)) => after.starts_with("[::1]"),
      _ => false,
    };
    ok && (allow_path || (url.path() == "/" && url.query().is_none() && url.fragment().is_none() && !raw.ends_with(['/', ':', '?', '#'])))
  }

  fn single_hdr<'a>(req: &'a web::HttpRequest, name: &str, max: usize) -> Option<&'a str> {
    let mut it = req.headers().get_all(name);
    let v = it.next()?;
    (it.next().is_none() && v.as_bytes().len() <= max).then(|| v.to_str().ok()).flatten()
  }

  #[derive(serde::Serialize)]
  #[serde(untagged)]
  enum SseEventPayload<'a> {
    Connected { latest_seq: u64 },
    FullReload { reason: &'a str },
    Reloaded { path: &'a str, plugin_name: &'a str, replaced_fibers: usize },
    Failed { path: &'a str, error: &'a super::ReloadError },
    Skipped { path: &'a str, reason: &'a str },
    Custom { event: &'a str, payload: &'a str },
    CssUpdated { path: &'a str, href: &'a str, timestamp_ms: u64 },
  }

  impl<'a> From<&'a ReloadEvent> for SseEventPayload<'a> {
    fn from(ev: &'a ReloadEvent) -> Self {
      match ev {
        ReloadEvent::Connected { latest_seq } => Self::Connected { latest_seq: *latest_seq },
        ReloadEvent::FullReload { reason } => Self::FullReload { reason },
        ReloadEvent::Reloaded { path, plugin_name, replaced_fibers } => Self::Reloaded { path, plugin_name, replaced_fibers: *replaced_fibers },
        ReloadEvent::Failed { path, error } => Self::Failed { path, error },
        ReloadEvent::Skipped { path, reason } => Self::Skipped { path, reason },
        ReloadEvent::Custom { event, payload } => Self::Custom { event, payload },
        ReloadEvent::CssUpdated { path, href, timestamp_ms } => Self::CssUpdated { path, href, timestamp_ms: *timestamp_ms },
      }
    }
  }

  #[derive(serde::Serialize)]
  struct SseWireEnvelope<'a> {
    seq: u64,
    timestamp_ms: u64,
    #[serde(rename = "type")]
    event_type: &'static str,
    event: SseEventPayload<'a>,
  }

  fn encode_sse(env: &HmrEventEnvelope) -> Bytes {
    let wire = SseWireEnvelope { seq: env.seq, timestamp_ms: env.timestamp_ms, event_type: env.event.event_type(), event: SseEventPayload::from(&env.event) };
    let data = serde_json::to_string(&wire).unwrap_or_default();
    SseEvent::new().id(env.seq.to_string()).and_then(|e| e.event(env.event.event_type())).map(|e| Bytes::from(e.data(&data).into_bytes().to_vec())).unwrap_or_default()
  }

  #[doc(hidden)]
  const HMR_CLIENT_JS: &str = include_str!("../assets/hmr_client.js");

  pub struct HmrServerHandle {
    addr: SocketAddr,
    server: ntex::server::Server,
    system: ntex::rt::System,
    thread: Option<std::thread::JoinHandle<()>>,
  }

  impl HmrServerHandle {
    pub fn addr(&self) -> SocketAddr {
      self.addr
    }

    pub async fn start(port: u16, ctrl: HmrHttpControl) -> Result<Self, String> {
      let bind_addr = loopback_bind_addr(port);
      let listener = std::net::TcpListener::bind(bind_addr).map_err(|e| format!("bind HMR server on {bind_addr}: {e}"))?;
      let addr = listener.local_addr().map_err(|e| e.to_string())?;
      let (tx, rx) = tokio::sync::oneshot::channel::<Result<(ntex::server::Server, ntex::rt::System), String>>();
      let thread = std::thread::Builder::new()
        .name("cordis-dev-hmr".into())
        .spawn(move || {
          ntex::rt::System::new("cordis-dev-hmr", ntex::rt::DefaultRuntime).block_on(async move {
            let srv = ntex::web::HttpServer::new(async move |_| {
              let c = ctrl.clone();
              ntex::web::App::new().configure(move |cfg| c.configure_ntex(cfg))
            })
            .workers(1)
            .disable_signals()
            .listen(listener, ntex::SharedCfg::new("cordis-dev-hmr"));
            match srv {
              Ok(bound) => {
                let handle = bound.run();
                let _ = tx.send(Ok((handle.clone(), ntex::rt::System::current())));
                let _ = handle.await;
              }
              Err(e) => {
                let _ = tx.send(Err(e.to_string()));
              }
            }
          });
        })
        .map_err(|e| format!("spawn HMR server thread: {e}"))?;
      let (server, system) = rx.await.map_err(|_| "HMR server thread terminated before ready".to_string())??;
      Ok(Self { addr, server, system, thread: Some(thread) })
    }

    pub async fn shutdown(mut self) {
      self.server.stop(true).await;
      self.system.stop();
      if let Some(t) = self.thread.take() {
        let _ = tokio::task::spawn_blocking(move || {
          let _ = t.join();
        })
        .await;
      }
    }
  }
}

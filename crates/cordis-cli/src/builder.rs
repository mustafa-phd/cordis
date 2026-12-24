//! Native WASM plugin builder, dev watch loop, and automatic WASM/CSS hot reload (HMR).

#[cfg(feature = "hmr")]
pub mod hmr {
  //! Automatic WASM plugin and CSS stylesheet hot reload for Cordis.

  pub use http::{HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME, HmrHttpControl, JS_CONTENT_TYPE, loopback_bind_addr};
  pub use watcher::WasmHmr;

  use std::fmt;
  use std::path::PathBuf;
  use std::time::Duration;

  use cordis_fs::FsError;
  use cordis_package_wasm::WasmHostError;
  use serde::{Deserialize, Serialize};

  pub use cordis_package_wasm::{POSTCARD_CONTENT_TYPE, decode_postcard, encode_postcard, is_forbidden_native_extension, is_wasm_path};

  pub use cordis_server::sse::SSE_CONTENT_TYPE;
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
    use cordis_package_wasm::{WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmSignatureEnvelope};
    use futures_util::future::join_all;
    use tokio::sync::{Mutex as AsyncMutex, broadcast, mpsc};
    use tokio::task::JoinHandle;

    use super::{HmrConfig, HmrError, HmrEventEnvelope, ReloadError, ReloadErrorPhase, ReloadEvent, is_css_path, is_forbidden_native_extension, is_wasm_path};
    use crate::cli::internal::non_empty_parent;
    use crate::runtime::worker::debouncer::{WatchDebouncer, run_debounced_channel_loop};
    use cordis_core::now_epoch_ms;

    const MAX_SIG_SIDECAR_BYTES: usize = 256 * 1024;

    #[derive(Clone)]
    struct Entry {
      component: Component,
      manifest: Arc<WasmPluginManifest>,
      observer: Option<WasmPluginObserver>,
      digest: Blake3Hash,
      sig_digest: Option<Blake3Hash>,
      manifest_digest: Option<Blake3Hash>,
      reload_context: Option<crate::runtime::include::WasmDeclReloadContext>,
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
        &self, path: impl AsRef<Path>, component: Component, manifest: WasmPluginManifest, observer: Option<WasmPluginObserver>, reload_context: Option<crate::runtime::include::WasmDeclReloadContext>,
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
          if t.split('/').any(|seg| crate::runtime::config::DEFAULT_IGNORED_WATCH_DIRS.contains(&seg)) {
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
          is_css_path(t)
            || is_wasm_path(t)
            || t.strip_suffix(".sig").or_else(|| t.strip_suffix(".SIG")).is_some_and(is_wasm_path)
            || t.rsplit('/').next().and_then(sidecar_manifest_wasm_name).is_some()
        }));
        let debounce_ms = u64::try_from(self.inner.config.debounce.as_millis()).unwrap_or(u64::MAX);
        let fs_debounce_ms = (debounce_ms / 4).clamp(10, 40).min(debounce_ms.max(1));
        let opts = WatchOptions { filter: Some(filter), debounce_ms: Some(fs_debounce_ms) };
        let watcher = fs.watch(input, opts).map_err(HmrError::Fs)?;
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
          if rel.components().any(|c| c.as_os_str().to_str().is_some_and(|s| crate::runtime::config::DEFAULT_IGNORED_WATCH_DIRS.contains(&s))) {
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
      fn attach_existing_template_caches_to_watcher(&self, watcher: &Arc<Watcher>) {
        let watcher_key = Arc::as_ptr(watcher) as usize;
        let caches: Vec<(usize, TemplateCacheArc)> = {
          let map = lock(&self.inner.template_caches);
          map.iter().filter(|(_, entry)| !entry.watchers.contains_key(&watcher_key)).map(|(&k, entry)| (k, Arc::clone(&entry.cache))).collect()
        };
        let mut stale = Vec::new();
        for (cache_key, cache) in caches {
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
        for tw in stale {
          tw.dispose();
        }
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
        let mut stale = Vec::new();
        for watcher in watchers {
          let watcher_key = Arc::as_ptr(&watcher) as usize;
          let tw = cordis_template::TemplateWatcher::attach(Arc::clone(&watcher), Arc::clone(&cache), Some(self.template_invalidation_listener(&watcher)));
          let mut map = lock(&self.inner.template_caches);
          if let Some(entry) = map.get_mut(&cache_key) {
            if let Some(prev) = entry.watchers.insert(watcher_key, tw) {
              stale.push(prev);
            }
          } else {
            stale.push(tw);
          }
        }
        for tw in stale {
          tw.dispose();
        }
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
      pub fn bind_template_registry(&self, registry: &crate::runtime::worker::builtin_registry::TemplateServiceRegistry) {
        let reg_key = registry.identity_key();
        if lock(&self.inner.template_registry_unsubs).contains_key(&reg_key) {
          return;
        }
        let weak = Arc::downgrade(&self.inner);
        let (initial, unsub) = registry.subscribe(move |ev| {
          let Some(inner) = weak.upgrade() else { return };
          let hmr = WasmHmr { inner };
          match ev {
            crate::runtime::worker::builtin_registry::TemplateServiceEvent::Added(svc) => hmr.on_template_cache_added(svc.cache()),
            crate::runtime::worker::builtin_registry::TemplateServiceEvent::Removed(svc) => hmr.on_template_cache_removed(svc.cache()),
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
        let cur_sig_digest = hash_sidecar(&key);
        let cur_manifest_digest = hash_manifest_sidecar(&key);
        let sig_unchanged = cur_sig_digest == e.sig_digest;
        let manifest_unchanged = cur_manifest_digest == e.manifest_digest;
        let fallback_name = {
          let n = e.manifest.name.trim();
          if n.is_empty() { "wasm-plugin" } else { n }.to_owned()
        };
        let sidecar_base = non_empty_parent(&key);
        let effective_manifest = if let Some(ref rc) = e.reload_context {
          match crate::runtime::include::resolve_wasm_manifest_for_path(&key, &fallback_name, &rc.decl, rc.base_dir.as_deref().or(sidecar_base), Some(loader), rc.preloaded_manifest.as_ref()) {
            Ok(resolved) => Arc::new(resolved),
            Err(er) => {
              if !manifest_unchanged && let Some(slot) = lock(&self.inner.plugins).get_mut(&key) {
                slot.manifest_digest = Some(Blake3Hash::ZERO);
              }
              return ReloadEvent::Failed {
                path: pstr.clone(),
                error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: fallback_name, path: pstr, message: format!("{}: {}", er.code, er.message), fiber_ids: vec![] },
              };
            }
          }
        } else {
          match crate::runtime::config::load_confined_sidecar_manifest(&key, sidecar_base) {
            Ok(Some((_, loaded))) => {
              if let Err(er) = loader.resolve_manifest_limits(&loaded).and_then(|_| loader.resolve_manifest_wasi_policy(&loaded)).and_then(|_| loader.resolve_manifest_fs_root(&loaded)) {
                if !manifest_unchanged && let Some(slot) = lock(&self.inner.plugins).get_mut(&key) {
                  slot.manifest_digest = Some(Blake3Hash::ZERO);
                }
                return ReloadEvent::Failed {
                  path: pstr.clone(),
                  error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: fallback_name, path: pstr, message: er.to_string(), fiber_ids: vec![] },
                };
              }
              Arc::new(loaded)
            }
            Ok(None) => Arc::clone(&e.manifest),
            Err(er) => {
              if !manifest_unchanged && let Some(slot) = lock(&self.inner.plugins).get_mut(&key) {
                slot.manifest_digest = Some(Blake3Hash::ZERO);
              }
              return ReloadEvent::Failed { path: pstr.clone(), error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: fallback_name, path: pstr, message: er, fiber_ids: vec![] } };
            }
          }
        };
        let n = effective_manifest.name.trim();
        let name = if n.is_empty() { fallback_name } else { n.to_owned() };
        let err = |phase, message, fiber_ids| ReloadEvent::Failed { path: pstr.clone(), error: ReloadError { phase, plugin_name: name.clone(), path: pstr.clone(), message, fiber_ids } };
        let skip = (skip_unchanged && sig_unchanged && manifest_unchanged && e.digest != Blake3Hash::ZERO).then_some(e.digest);
        let comp = match loader.compile_file_with_manifest_if_changed_async(&key, &effective_manifest, skip).await {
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
        let new_comp = match loader.into_component_with_manifest(comp, &effective_manifest, obs.clone()) {
          Ok(nc) => {
            let new_inject = match &e.reload_context {
              Some(rc) => crate::runtime::include::merge_component_inject(&loader.resolve_manifest_inject(&effective_manifest), rc.decl_inject.clone()),
              None => crate::runtime::include::merge_component_inject(nc.inject_deps(), e.component.inject_deps().clone()),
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
      let bytes = crate::cli::env::io::read_bounded_bytes(path, max_bytes).ok()?;
      Some(blake3_hash(&bytes))
    }

    fn hash_sidecar(wasm_path: &Path) -> Option<Blake3Hash> {
      hash_bounded_file(&WasmSignatureEnvelope::sidecar_path_for(wasm_path), MAX_SIG_SIDECAR_BYTES)
    }

    fn hash_manifest_sidecar(wasm_path: &Path) -> Option<Blake3Hash> {
      let sidecar = cordis_package_wasm::find_wasm_sidecar_manifest(wasm_path)?;
      hash_bounded_file(&sidecar, crate::cli::env::io::MAX_MANIFEST_FILE_BYTES)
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
    use super::{HmrEventEnvelope, HmrReloadRequest, HmrReloadResponse, POSTCARD_CONTENT_TYPE, ReloadEvent, SSE_CONTENT_TYPE, decode_postcard, encode_postcard};
    use cordis_core::now_epoch_ms;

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

    impl HmrHttpControl {
      pub fn new(hmr: WasmHmr) -> Self {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).expect("OS CSPRNG failed");
        Self::with_token(hmr, encode_hex_lower(&bytes))
      }

      pub fn with_token(hmr: WasmHmr, token: impl Into<String>) -> Self {
        let token = token.into();
        let auth_digest = blake3_hash(token.as_bytes());
        let events_cookie_token = if token.is_empty() {
          String::new()
        } else {
          let mut bytes = [0u8; 32];
          getrandom::fill(&mut bytes).expect("OS CSPRNG failed");
          encode_hex_lower(&bytes)
        };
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
    pub const HMR_CLIENT_JS: &str = include_str!("../assets/hmr_client.js");
  }
}

#[cfg(feature = "builder")]
mod build_impl {
  //! Polyglot WASM plugin builder, source-watch filtering (`GlobMatcher` + `load_workspace_manifests`),
  //! atomic artifact staging, and `cordis dev` loop sharing `WatchDebouncer`.

  use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
  use std::fmt;
  use std::path::{Path, PathBuf};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::time::{Duration, Instant};

  use crate::runtime::include::resolve_config_sync;
  use cordis_fs::{EntryType, Fs, GlobMatcher, LocalFs, WalkOptions, WatchFilter, WatchOptions};
  use cordis_integrity::{MlDsa65Keypair, MlDsa65SecretKey};
  use cordis_package_wasm::{WasmSignatureEnvelope, validate_wasm_component_header};
  use futures_util::StreamExt;
  use tokio::process::Command;
  use tokio::sync::{Semaphore, mpsc};
  use url::Url;

  #[cfg(feature = "hmr")]
  use crate::builder::hmr::{HmrConfig, HmrHttpControl, ReloadError, ReloadErrorPhase, ReloadEvent, WasmHmr, loopback_bind_addr};
  use crate::cli::env::loader::{CliEnvResult, load_cli_env_for_config_with_process_env};
  use crate::cli::internal::{ConfineError, canonicalize_under_canon_root, has_traversal_or_abs, non_empty_parent, parent_dir_or_dot, resolve_relative_path, write_file_atomic};
  use crate::cli::{BuildOptions, DevOptions};
  pub use crate::runtime::config::{BuildRunOptions, DEFAULT_IGNORED_WATCH_DIRS};
  use crate::runtime::config::{
    DEFAULT_WIT_WORLD, PluginBuildConfig, PluginPolicyError, PluginToolchain, extract_plugin_builds, resolve_wasm_signing_plugin_name, validate_secret_key_permissions, validate_wit_world,
  };
  use crate::runtime::diagnostics::integrity::{load_secret_key, load_trust_store_from_paths};
  use crate::runtime::worker::debouncer::run_debounced_channel_loop;
  use crate::runtime::worker::{NativeRuntime, WatchDebouncer, build_logger};

  type Result<T> = std::result::Result<T, BuildError>;

  const MAX_PLUGIN_MANIFESTS: usize = 128;

  const PRESET_BUILD_HOST_ENV_ALLOWLIST: &[&str] =
    &["PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP", "WASI_SDK_PATH", "LANG", "LC_ALL", "TERM", "SYSTEMROOT", "WINDIR", "RUSTUP_HOME", "CARGO_TARGET_DIR", "SSL_CERT_FILE", "SSL_CERT_DIR"];

  fn host_cargo_target_dir() -> Option<std::ffi::OsString> {
    std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty())
  }

  fn resolve_cargo_target_root(spec: &ResolvedPluginBuild, env_map: Option<&BTreeMap<String, String>>) -> PathBuf {
    let raw = if spec.uses_preset_build {
      host_cargo_target_dir().map(PathBuf::from)
    } else {
      env_map.and_then(|m| m.get("CARGO_TARGET_DIR")).filter(|v| !v.is_empty()).map(PathBuf::from).or_else(|| host_cargo_target_dir().map(PathBuf::from))
    };
    raw.map(|p| resolve_relative_path(&spec.source_dir, p)).unwrap_or_else(|| spec.source_dir.join("target"))
  }

  fn apply_preset_build_env(cmd: &mut Command, prog: &str) {
    cmd.env_clear();
    for key in PRESET_BUILD_HOST_ENV_ALLOWLIST {
      if let Some(val) = std::env::var_os(key)
        && (*key != "CARGO_TARGET_DIR" || !val.is_empty())
      {
        cmd.env(key, val);
      }
    }
    if matches!(prog, "clang" | "clang++")
      && let Some(sdk) = std::env::var_os("WASI_SDK_PATH").filter(|s| !s.is_empty())
    {
      let bin = PathBuf::from(sdk).join("bin");
      if bin.join(prog).is_file() {
        let mut ps = vec![bin];
        if let Some(p) = std::env::var_os("PATH") {
          ps.extend(std::env::split_paths(&p));
        }
        if let Ok(j) = std::env::join_paths(ps) {
          cmd.env("PATH", j);
        }
      }
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum BuildError {
    Policy(PluginPolicyError),
    Message(String),
  }
  impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::Policy(e) => write!(f, "{e}"),
        Self::Message(m) => f.write_str(m),
      }
    }
  }
  impl std::error::Error for BuildError {}
  impl From<PluginPolicyError> for BuildError {
    fn from(e: PluginPolicyError) -> Self {
      Self::Policy(e)
    }
  }

  #[derive(Debug, Clone)]
  pub struct ResolvedPluginBuild {
    pub id: String,
    pub explicit_id: Option<String>,
    pub source_dir: PathBuf,
    pub toolchain: PluginToolchain,
    pub sign_key_path: Option<PathBuf>,
    pub watch_ignore: Vec<String>,
    pub ignore_dirs: Vec<String>,
    pub watch_extensions: Vec<String>,
    pub output_path: PathBuf,
    pub artifact_path: Option<PathBuf>,
    pub command_steps: Vec<Vec<String>>,
    pub uses_default_cargo: bool,
    pub uses_preset_build: bool,
    pub target: String,
    pub world: String,
    pub release: bool,
  }

  #[derive(Debug, Clone)]
  pub struct PluginBuildSuccess {
    pub id: String,
    pub output_path: PathBuf,
    pub bytes: usize,
    pub duration_ms: u64,
    pub signed: bool,
  }

  #[derive(Debug, Clone, Default)]
  pub struct BuildSummary {
    pub outcomes: Vec<PluginBuildOutcome>,
  }
  impl ResolvedPluginBuild {
    pub fn command_steps(&self) -> &[Vec<String>] {
      &self.command_steps
    }
  }
  #[derive(Debug, Clone)]
  pub enum PluginBuildOutcome {
    Success(PluginBuildSuccess),
    Failed { id: String, error: BuildError },
  }
  impl BuildSummary {
    pub fn all_succeeded(&self) -> bool {
      self.outcomes.iter().all(|o| matches!(o, PluginBuildOutcome::Success(_)))
    }
  }

  fn argv(s: &str) -> Vec<String> {
    s.split_whitespace().map(ToString::to_string).collect()
  }
  fn bmsg(m: impl fmt::Display) -> BuildError {
    BuildError::Message(m.to_string())
  }
  fn bctx(ctx: &str, e: impl fmt::Display) -> BuildError {
    BuildError::Message(format!("{ctx}: {e}"))
  }
  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum PackageBuild {
    Bool(bool),
    Other(serde::de::IgnoredAny),
  }

  #[derive(Default, serde::Deserialize)]
  struct CargoPackage {
    name: Option<String>,
    build: Option<PackageBuild>,
  }

  #[derive(Default, serde::Deserialize)]
  struct CargoLib {
    name: Option<String>,
    #[serde(rename = "proc-macro", alias = "proc_macro")]
    proc_macro: Option<bool>,
  }

  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum CargoDepSpec {
    Table { path: Option<String>, workspace: Option<bool> },
    Other(serde::de::IgnoredAny),
  }

  impl CargoDepSpec {
    fn path(&self) -> Option<&str> {
      match self {
        Self::Table { path: Some(p), .. } => Some(p.as_str()),
        _ => None,
      }
    }
    fn is_workspace(&self) -> bool {
      matches!(self, Self::Table { workspace: Some(true), .. })
    }
  }

  #[derive(Default, serde::Deserialize)]
  struct CargoWorkspace {
    members: Option<Vec<String>>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    dependencies: BTreeMap<String, CargoDepSpec>,
  }

  #[derive(Default, serde::Deserialize)]
  struct CargoTargetDeps {
    #[serde(default)]
    dependencies: BTreeMap<String, CargoDepSpec>,
    #[serde(default, rename = "dev-dependencies")]
    dev_dependencies: BTreeMap<String, CargoDepSpec>,
    #[serde(default, rename = "build-dependencies")]
    build_dependencies: BTreeMap<String, CargoDepSpec>,
  }

  #[derive(Default, serde::Deserialize)]
  struct CargoManifest {
    package: Option<CargoPackage>,
    lib: Option<CargoLib>,
    workspace: Option<CargoWorkspace>,
    #[serde(default)]
    dependencies: BTreeMap<String, CargoDepSpec>,
    #[serde(default, rename = "dev-dependencies")]
    dev_dependencies: BTreeMap<String, CargoDepSpec>,
    #[serde(default, rename = "build-dependencies")]
    build_dependencies: BTreeMap<String, CargoDepSpec>,
    #[serde(default)]
    target: BTreeMap<String, CargoTargetDeps>,
    #[serde(default)]
    patch: BTreeMap<String, BTreeMap<String, CargoDepSpec>>,
    #[serde(default)]
    replace: BTreeMap<String, CargoDepSpec>,
  }

  pub fn detect_plugin_toolchain(dir: &Path) -> Option<PluginToolchain> {
    use PluginToolchain::*;
    let has = |f: &str| dir.join(f).is_file();
    let by_file: &[(&[&str], PluginToolchain)] = &[(&["Cargo.toml"], Rust), (&["go.mod"], Go), (&["pyproject.toml", "app.py", "plugin.py", "main.py"], Python), (&["tsconfig.json"], TypeScript)];
    for &(fs, tc) in by_file {
      if fs.iter().any(|f| has(f)) {
        return Some(tc);
      }
    }
    let mut exts: Vec<String> = std::fs::read_dir(dir).ok()?.flatten().filter_map(|e| e.path().extension()?.to_str().map(str::to_ascii_lowercase)).collect();
    if let Ok(src_rd) = std::fs::read_dir(dir.join("src")) {
      exts.extend(src_rd.flatten().filter_map(|e| e.path().extension()?.to_str().map(str::to_ascii_lowercase)));
    }
    let ext = |l: &[&str]| exts.iter().any(|e| l.contains(&e.as_str()));
    if has("package.json") {
      return Some(if ext(&["ts", "mts", "cts"]) { TypeScript } else { JavaScript });
    }
    if has("CMakeLists.txt") {
      return Some(if ext(&["cpp", "cc", "cxx", "hpp"]) { Cpp } else { C });
    }
    let by_ext: &[(PluginToolchain, &[&str])] =
      &[(Cpp, &["cpp", "cc", "cxx"]), (C, &["c"]), (Python, &["py"]), (Go, &["go"]), (TypeScript, &["ts", "mts", "cts"]), (JavaScript, &["js", "mjs", "cjs"])];
    by_ext.iter().find(|(_, l)| ext(l)).map(|(tc, _)| *tc)
  }

  pub fn resolve_plugin_toolchain(cfg: Option<PluginToolchain>, dir: &Path) -> Result<PluginToolchain> {
    match cfg {
      Some(PluginToolchain::Auto) | None => detect_plugin_toolchain(dir).ok_or_else(|| {
        bmsg(format!(
          "unable to auto-detect plugin toolchain in `{}`; specify a built-in `toolchain` \
         (rust, c, cpp, go, python, javascript, typescript) or configure an explicit `build: [...]` command in cordis.yml",
          dir.display()
        ))
      }),
      Some(tc) => Ok(tc),
    }
  }

  const DEFAULT_ENTRY_STEMS: &[&str] = &["plugin", "main", "index", "lib", "app"];
  const PYTHON_ENTRY_STEMS: &[&str] = &["main", "index", "lib", "app"];

  fn probe_entry(dir: &Path, stems: &[&str], exts: &[&str], def: &str) -> String {
    for stem in stems {
      for ext in exts {
        for pfx in ["src/", ""] {
          let c = format!("{pfx}{stem}.{ext}");
          if dir.join(&c).is_file() {
            return c;
          }
        }
      }
    }
    def.into()
  }

  fn parse_ts_out_dir(dir: &Path) -> std::result::Result<String, String> {
    #[derive(serde::Deserialize)]
    struct TsCompilerOptions {
      #[serde(rename = "outDir")]
      out_dir: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct TsConfig {
      #[serde(rename = "compilerOptions")]
      compiler_options: Option<TsCompilerOptions>,
    }
    let tsconfig = dir.join("tsconfig.json");
    if !tsconfig.exists() && std::fs::symlink_metadata(&tsconfig).is_err() {
      return Ok("dist".into());
    }
    let raw_json = match crate::cli::env::io::read_bounded_string_nofollow(&tsconfig, crate::cli::env::io::MAX_CONFIG_FILE_BYTES) {
      Ok(s) => s,
      Err(e) => return Err(format!("tsconfig.json unreadable: {e}")),
    };
    let Ok(parsed) = serde_json::from_str::<TsConfig>(&raw_json) else {
      return Ok("dist".into());
    };
    let Some(raw) = parsed.compiler_options.and_then(|c| c.out_dir) else {
      return Ok("dist".into());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
      return Ok("dist".into());
    }
    if trimmed.contains('\0') || trimmed.contains('\\') || has_traversal_or_abs(Path::new(trimmed)) {
      return Err(format!("tsconfig.json compilerOptions.outDir `{trimmed}` must be a relative path within the plugin directory"));
    }
    let mut cleaned = trimmed;
    while let Some(rest) = cleaned.strip_prefix("./") {
      cleaned = rest;
    }
    let cleaned = cleaned.trim_end_matches('/');
    if cleaned.is_empty() || cleaned == "." { Ok(".".into()) } else { Ok(cleaned.to_owned()) }
  }

  fn resolve_cargo_wasm_filename(source_dir: &Path) -> Option<String> {
    let raw = crate::cli::env::io::read_bounded_string_nofollow(&source_dir.join("Cargo.toml"), crate::cli::env::io::MAX_CONFIG_FILE_BYTES).ok()?;
    let parsed: CargoManifest = toml::from_str(&raw).ok()?;
    let name = parsed.lib.as_ref().and_then(|l| l.name.as_deref()).or_else(|| parsed.package.as_ref().and_then(|p| p.name.as_deref()))?.trim();
    if name.is_empty() {
      return None;
    }
    Some(format!("{}.wasm", name.replace('-', "_")))
  }

  pub fn preset_build_steps(tc: PluginToolchain, dir: &Path, target: &str, world: &str, release: bool, output: &Path) -> Vec<Vec<String>> {
    let out = output.to_string_lossy().into_owned();
    let wit = ["wit", "wit/world.wit", "../wit"].into_iter().find(|c| dir.join(c).exists()).unwrap_or("wit");
    let with_out = |mut v: Vec<String>| {
      v.push(out.clone());
      v
    };
    let wasi_sysroot =
      || std::env::var("WASI_SDK_PATH").ok().filter(|s| !s.is_empty()).map(|sdk| PathBuf::from(sdk).join("share/wasi-sysroot")).filter(|p| p.is_dir()).map(|p| format!("--sysroot={}", p.display()));
    let clang_step = |cc: &str, sysroot: Option<&str>| {
      let mut step = vec![cc.to_owned(), "--target=wasm32-wasip2".into()];
      if let Some(sr) = sysroot {
        step.push(sr.to_owned());
      }
      step
    };
    match tc {
      PluginToolchain::Auto | PluginToolchain::Rust => {
        vec![argv(&format!("cargo build --target {target}{}", if release { " --release" } else { "" }))]
      }
      PluginToolchain::C => {
        let entry = probe_entry(dir, DEFAULT_ENTRY_STEMS, &["c"], "src/plugin.c");
        let world_stem = world.replace('-', "_");
        let sysroot = wasi_sysroot();
        let mut step = clang_step("clang", sysroot.as_deref());
        step.push(if release { "-O2" } else { "-O0" }.into());
        step.extend(argv("-mexec-model=reactor -Igen"));
        step.push(entry);
        step.extend(argv(&format!("gen/{world_stem}.c gen/{world_stem}_component_type.o -o")));
        vec![argv(&format!("wit-bindgen c --world {world} --out-dir gen {wit}")), with_out(step)]
      }
      PluginToolchain::Cpp => {
        let entry = probe_entry(dir, DEFAULT_ENTRY_STEMS, &["cpp", "cc", "cxx"], "src/plugin.cpp");
        let world_stem = world.replace('-', "_");
        let opt = if release { "-O2" } else { "-O0" };
        let sysroot = wasi_sysroot();

        let mut cc_step = clang_step("clang", sysroot.as_deref());
        cc_step.push(opt.into());
        cc_step.extend(argv(&format!("-Igen -c gen/{world_stem}.c -o gen/{world_stem}.o")));

        let mut cxx_step = clang_step("clang++", sysroot.as_deref());
        cxx_step.push("-std=c++20".into());
        cxx_step.push(opt.into());
        cxx_step.push("-fno-exceptions".into());
        cxx_step.extend(argv("-mexec-model=reactor -Igen"));
        cxx_step.push(entry);
        cxx_step.extend(argv(&format!("gen/{world_stem}.o gen/{world_stem}_component_type.o -o")));

        vec![argv(&format!("wit-bindgen c --world {world} --out-dir gen {wit}")), cc_step, with_out(cxx_step)]
      }
      PluginToolchain::Go => {
        let mut c = with_out(argv(&format!("tinygo build -target=wasip2 --wit-package {wit} --wit-world {world} -o")));
        c.push(".".into());
        vec![argv(&format!("wit-bindgen-go generate --world {world} --out internal/gen {wit}")), c]
      }
      PluginToolchain::Python => {
        let e = probe_entry(dir, PYTHON_ENTRY_STEMS, &["py"], "app.py");
        let m = Path::new(&e).file_stem().and_then(|s| s.to_str()).unwrap_or("app");
        let mut step = argv(&format!("componentize-py -d {wit} -w {world} componentize"));
        if e.starts_with("src/") {
          step.push("-p".into());
          step.push("src".into());
        }
        step.push(m.into());
        step.push("-o".into());
        vec![with_out(step)]
      }
      PluginToolchain::JavaScript => {
        let e = probe_entry(dir, DEFAULT_ENTRY_STEMS, &["js", "mjs"], "src/plugin.js");
        vec![with_out(argv(&format!("jco componentize {e} --wit {wit} --world-name {world} -o")))]
      }
      PluginToolchain::TypeScript => {
        let e = probe_entry(dir, DEFAULT_ENTRY_STEMS, &["ts", "mts"], "src/plugin.ts");
        let stem = Path::new(&e).file_stem().and_then(|s| s.to_str()).unwrap_or("plugin");
        let out_dir = parse_ts_out_dir(dir).unwrap_or_else(|_| "dist".into());
        let js_entry = if out_dir == "." { format!("{stem}.js") } else { format!("{out_dir}/{stem}.js") };
        let jco_step = vec!["jco".into(), "componentize".into(), js_entry, "--wit".into(), wit.into(), "--world-name".into(), world.into(), "-o".into(), out];
        vec![vec!["tsc".into()], jco_step]
      }
    }
  }

  pub(crate) fn preset_required_binaries(tc: PluginToolchain, dir: &Path) -> Vec<String> {
    let mut bins = Vec::new();
    for step in preset_build_steps(tc, dir, "wasm32-wasip2", DEFAULT_WIT_WORLD, false, Path::new("out.wasm")) {
      if let Some(prog) = step.first()
        && !bins.iter().any(|b| b == prog)
      {
        bins.push(prog.clone());
      }
    }
    bins
  }

  pub fn matches_source_watch_path_with_filters(rel_path: &str, tc: PluginToolchain, extra_ext: &[String], extra_ignore: &HashSet<String>, ignore_matcher: Option<&GlobMatcher>) -> bool {
    let norm = rel_path.replace('\\', "/");
    let t = norm.trim_start_matches("./").trim_start_matches('/');
    if t.is_empty() || t.split('/').any(|s| DEFAULT_IGNORED_WATCH_DIRS.contains(&s) || extra_ignore.contains(s)) || ignore_matcher.is_some_and(|m| m.is_match(t)) {
      return false;
    }
    let (names, exts): (&[&str], &[&str]) = match tc {
      PluginToolchain::Auto | PluginToolchain::Rust => (&["Cargo.toml", "Cargo.lock"], &["rs", "toml", "wit"]),
      PluginToolchain::C => (&["CMakeLists.txt", "Makefile"], &["c", "h", "wit"]),
      PluginToolchain::Cpp => (&["CMakeLists.txt", "Makefile"], &["cpp", "cc", "cxx", "hpp", "h", "wit"]),
      PluginToolchain::Go => (&["go.mod", "go.sum"], &["go", "mod", "sum", "wit"]),
      PluginToolchain::Python => (&["pyproject.toml"], &["py", "toml", "wit"]),
      PluginToolchain::JavaScript => (&["package.json"], &["js", "mjs", "cjs", "wit"]),
      PluginToolchain::TypeScript => (&["package.json", "tsconfig.json"], &["ts", "mts", "cts", "wit"]),
    };
    let p = Path::new(t);
    if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| names.contains(&n)) {
      return true;
    }
    p.extension()
      .and_then(|e| e.to_str())
      .map(str::to_ascii_lowercase)
      .is_some_and(|ext| exts.contains(&ext.as_str()) || extra_ext.iter().any(|e| e.trim().trim_start_matches('.').eq_ignore_ascii_case(&ext)))
  }

  pub fn try_source_watch_filter(tc: PluginToolchain, extra_ext: Vec<String>, extra_ignore: HashSet<String>, watch_ignore: &[String]) -> Result<WatchFilter> {
    let m = (!watch_ignore.is_empty()).then(|| GlobMatcher::try_new(watch_ignore).map_err(|e| bctx("invalid watch_ignore glob", e))).transpose()?;
    Ok(WatchFilter::Predicate(Arc::new(move |rel: &str, _| matches_source_watch_path_with_filters(rel, tc, &extra_ext, &extra_ignore, m.as_ref()))))
  }

  fn push_path_deps(t: &BTreeMap<String, CargoDepSpec>, pfx: &str, out: &mut Vec<(String, String)>) {
    for (n, v) in t {
      if let Some(dp) = v.path() {
        out.push((format!("{pfx} `{n}`"), dp.to_owned()));
      }
    }
  }

  fn collect_override_path_deps(parsed: &CargoManifest, out: &mut Vec<(String, String)>) {
    for (src, t) in &parsed.patch {
      push_path_deps(t, &format!("patch.{src}"), out);
    }
    push_path_deps(&parsed.replace, "replace", out);
  }

  fn collect_local_path_deps(parsed: &CargoManifest, include_workspace_deps: bool, out: &mut Vec<(String, String)>) {
    for (s, t) in [("dependencies", &parsed.dependencies), ("dev-dependencies", &parsed.dev_dependencies), ("build-dependencies", &parsed.build_dependencies)] {
      push_path_deps(t, s, out);
    }
    if include_workspace_deps && let Some(ref ws) = parsed.workspace {
      push_path_deps(&ws.dependencies, "workspace.dependencies", out);
    }
    for (cfg, td) in &parsed.target {
      for (s, t) in [("dependencies", &td.dependencies), ("dev-dependencies", &td.dev_dependencies), ("build-dependencies", &td.build_dependencies)] {
        push_path_deps(t, &format!("target.{cfg}.{s}"), out);
      }
    }
    collect_override_path_deps(parsed, out);
  }

  fn collect_workspace_inherited_deps(parsed: &CargoManifest, out: &mut Vec<(String, String)>) {
    let mut push = |t: &BTreeMap<String, CargoDepSpec>, pfx: &str| {
      for (n, v) in t {
        if v.is_workspace() {
          out.push((format!("{pfx} `{n}`"), n.clone()));
        }
      }
    };
    for (s, t) in [("dependencies", &parsed.dependencies), ("dev-dependencies", &parsed.dev_dependencies), ("build-dependencies", &parsed.build_dependencies)] {
      push(t, s);
    }
    for (cfg, td) in &parsed.target {
      for (s, t) in [("dependencies", &td.dependencies), ("dev-dependencies", &td.dev_dependencies), ("build-dependencies", &td.build_dependencies)] {
        push(t, &format!("target.{cfg}.{s}"));
      }
    }
  }

  fn check_no_cargo_config(dir: &Path, lbl: &str, pol: &impl Fn(String) -> BuildError) -> Result<()> {
    let cargo_dir = match cordis_fs::open_dir_nofollow(&dir.join(".cargo")) {
      Ok(d) => d,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
      Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => {
        if cordis_fs::open_dir_nofollow(dir).and_then(|d| d.symlink_metadata(".cargo")).is_ok_and(|m| !m.file_type().is_symlink()) {
          return Ok(());
        }
        return Err(pol(format!("forbidden symlinked `.cargo` in {lbl}")));
      }
      Err(_) => return Err(pol(format!("forbidden symlinked `.cargo` in {lbl}"))),
    };
    for (name, rel) in [("config.toml", ".cargo/config.toml"), ("config", ".cargo/config")] {
      if cargo_dir.symlink_metadata(name).is_ok() {
        return Err(pol(format!("forbidden Cargo config `{rel}` in {lbl}")));
      }
    }
    Ok(())
  }

  fn block_on_walk<T: Send>(fut: impl std::future::Future<Output = T> + Send) -> T {
    let run = || tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio runtime").block_on(fut);
    if tokio::runtime::Handle::try_current().is_ok() { std::thread::scope(|s| s.spawn(run).join().expect("walk thread")) } else { run() }
  }

  fn load_workspace_manifests(root: &Path, excludes: &[String], members: &[String], pol: &impl Fn(String) -> BuildError) -> Result<Vec<PathBuf>> {
    GlobMatcher::try_new(members).map_err(|e| pol(format!("invalid workspace glob: {e}")))?;
    let ex_m = (!excludes.is_empty()).then(|| GlobMatcher::try_new(excludes)).transpose().map_err(|e| pol(format!("invalid workspace exclude glob: {e}")))?;
    let excluded = |rel: &str| ex_m.as_ref().is_some_and(|ex| ex.is_match(rel) || rel.match_indices('/').any(|(i, _)| ex.is_match(&rel[..i])));
    let (mut dirs, mut has_glob) = (Vec::new(), false);
    for raw in members {
      if raw.contains(['*', '?', '[']) {
        has_glob = true;
        continue;
      }
      let rel = raw.trim_start_matches("./").trim_end_matches('/');
      if !excluded(rel) {
        let p = root.join(raw);
        if !p.join("Cargo.toml").is_file() {
          return Err(pol(format!("workspace member `{raw}` missing Cargo.toml")));
        }
        dirs.push(p);
      }
    }
    if has_glob {
      let fs = Fs::new();
      let root_url = Url::from_directory_path(root).map_err(|()| pol(format!("cannot convert `{}` to file URL", root.display())))?;
      let _mount = fs.mount(root_url.as_str(), Arc::new(LocalFs::new())).map_err(|e| pol(format!("workspace fs mount failed: {e}")))?;
      let mut exclude_pats: Vec<String> = DEFAULT_IGNORED_WATCH_DIRS.iter().flat_map(|d| [(*d).to_owned(), format!("**/{d}")]).collect();
      exclude_pats.extend(excludes.iter().cloned());
      let opts = WalkOptions { include_dirs: true, follow_symlinks: false, exclude: exclude_pats, ..WalkOptions::default() };
      let entries = block_on_walk(async {
        let mut stream = fs.glob(root_url, members, opts);
        let mut found = Vec::new();
        while let Some(item) = stream.next().await {
          if let Ok(entry) = item {
            found.push(entry);
          }
        }
        found
      });
      let mut seen = HashSet::new();
      for entry in entries {
        let Ok(dir) = entry.url.to_file_path() else {
          continue;
        };
        if !matches!(entry.entry_type, EntryType::Directory | EntryType::Symlink) || !dir.is_dir() {
          continue;
        }
        let canon = canonicalize_under_canon_root(root, &dir, true).map_err(|e| match e {
          ConfineError::Escapes => pol(format!("workspace member `{}` escapes plugin root", dir.display())),
          ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("workspace dir `{}` unreadable: {err}", dir.display())),
        })?;
        if seen.insert(canon) && dir.join("Cargo.toml").is_file() {
          dirs.push(dir);
        }
      }
    }
    Ok(dirs)
  }

  fn find_enclosing_workspace_root(root: &Path, home: Option<&Path>, pol: &impl Fn(String) -> BuildError) -> Option<(PathBuf, CargoManifest)> {
    let root_manifest = canonicalize_under_canon_root(root, &root.join("Cargo.toml"), true).ok()?;
    let root_text = crate::cli::env::io::read_bounded_string_nofollow(&root_manifest, crate::cli::env::io::MAX_CONFIG_FILE_BYTES).ok()?;
    let root_parsed: CargoManifest = toml::from_str(&root_text).ok()?;
    if root_parsed.workspace.is_some() {
      return None;
    }
    for anc in root.ancestors().skip(1) {
      if home == Some(anc) {
        break;
      }
      let cand = anc.join("Cargo.toml");
      let Ok(canon_cand) = canonicalize_under_canon_root(anc, &cand, true) else {
        continue;
      };
      let Ok(text) = crate::cli::env::io::read_bounded_string_nofollow(&canon_cand, crate::cli::env::io::MAX_CONFIG_FILE_BYTES) else {
        continue;
      };
      let Ok(parsed) = toml::from_str::<CargoManifest>(&text) else {
        continue;
      };
      let Some(ref ws) = parsed.workspace else {
        continue;
      };
      let members = ws.members.as_deref()?;
      if members.is_empty() || members.iter().any(|raw| has_traversal_or_abs(Path::new(raw))) {
        return None;
      }
      let Ok(member_dirs) = load_workspace_manifests(anc, &ws.exclude, members, pol) else {
        return None;
      };
      if member_dirs.iter().any(|md| canonicalize_under_canon_root(anc, md, true).ok().as_deref() == Some(root)) {
        return Some((anc.to_path_buf(), parsed));
      }
      return None;
    }
    None
  }

  fn verified_local_cordis_sdk_dep(root: &Path, dep_raw: &Path, home: Option<&Path>) -> Option<(PathBuf, PathBuf)> {
    let canon_dep = std::fs::canonicalize(dep_raw).ok()?;
    if !canon_dep.is_dir() {
      return None;
    }
    let dep_manifest = canonicalize_under_canon_root(&canon_dep, &canon_dep.join("Cargo.toml"), true).ok()?;
    let dep_text = crate::cli::env::io::read_bounded_string_nofollow(&dep_manifest, crate::cli::env::io::MAX_CONFIG_FILE_BYTES).ok()?;
    let dep_parsed: CargoManifest = toml::from_str(&dep_text).ok()?;
    if dep_parsed.package.as_ref().and_then(|p| p.name.as_deref()) != Some("cordis-package-sdk") {
      return None;
    }
    for anc in root.ancestors().skip(1) {
      if home == Some(anc) {
        break;
      }
      let cand = anc.join("Cargo.toml");
      let Ok(canon_cand) = canonicalize_under_canon_root(anc, &cand, true) else {
        continue;
      };
      let Ok(text) = crate::cli::env::io::read_bounded_string_nofollow(&canon_cand, crate::cli::env::io::MAX_CONFIG_FILE_BYTES) else {
        continue;
      };
      let Ok(parsed) = toml::from_str::<CargoManifest>(&text) else {
        continue;
      };
      if parsed.workspace.is_none() {
        continue;
      }
      if canon_dep.starts_with(anc) {
        return Some((anc.to_path_buf(), canon_dep));
      }
    }
    None
  }

  /// Fail-closed pre-build gate for Rust plugin sources, reusing `GlobMatcher` and
  /// `load_workspace_manifests` while enforcing symlink and path-traversal containment.
  pub fn validate_rust_plugin_source(dir: &Path, id: &str) -> Result<()> {
    let pol = |reason: String| BuildError::Policy(PluginPolicyError { path: format!("{id} ({})", dir.display()), reason });
    let root = std::fs::canonicalize(dir).map_err(|e| pol(format!("cannot canonicalize source dir: {e}")))?;
    if !root.is_dir() {
      return Err(pol("source path is not a directory".into()));
    }
    let home = std::env::var_os("HOME").and_then(|h| std::fs::canonicalize(h).ok());
    for anc in root.ancestors().skip(1) {
      if home.as_deref() == Some(anc) {
        break;
      }
      check_no_cargo_config(anc, &format!("ancestor `{}`", anc.display()), &pol)?;
    }
    let enclosing_ws = find_enclosing_workspace_root(&root, home.as_deref(), &pol);
    let confinement_root = enclosing_ws.as_ref().map_or(root.as_path(), |(p, _)| p.as_path());
    let scope_label = if enclosing_ws.is_some() { "workspace root" } else { "plugin root" };
    let inside = |base: &Path, t: &Path, lbl: &str, root_lbl: &str| -> Result<PathBuf> {
      canonicalize_under_canon_root(base, t, true).map_err(|e| match e {
        ConfineError::Escapes => pol(format!("{lbl} escapes {root_lbl}")),
        ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("{lbl} unreadable: {err}")),
      })
    };
    let mut allowed_sdk_ws: Option<PathBuf> = None;
    let (mut visited, mut queue) = (HashSet::new(), VecDeque::from([root.clone()]));
    let mut ws_path_deps: HashMap<String, String> = HashMap::new();
    if let Some((ref ws_root, ref ws_parsed)) = enclosing_ws {
      let mut ws_overrides = Vec::new();
      collect_override_path_deps(ws_parsed, &mut ws_overrides);
      for (dlbl, dp) in ws_overrides {
        let c = inside(confinement_root, &ws_root.join(&dp), &format!("workspace {dlbl}"), scope_label)?;
        queue.push_back(c);
      }
      if let Some(ref ws) = ws_parsed.workspace {
        for (n, v) in &ws.dependencies {
          if let Some(dp) = v.path() {
            ws_path_deps.insert(n.clone(), dp.to_owned());
          }
        }
      }
    }
    while let Some(cdir) = queue.pop_front() {
      if !visited.insert(cdir.clone()) {
        continue;
      }
      if visited.len() > MAX_PLUGIN_MANIFESTS {
        return Err(pol(format!("exceeds {MAX_PLUGIN_MANIFESTS} manifests")));
      }
      let lbl = format!("crate `{}`", cdir.display());
      let active_confinement: PathBuf = if cdir.starts_with(confinement_root) {
        confinement_root.to_path_buf()
      } else if let Some(ref sdk_ws) = allowed_sdk_ws
        && cdir.starts_with(sdk_ws)
      {
        sdk_ws.clone()
      } else {
        return Err(pol(format!("{lbl} escapes {scope_label}")));
      };
      check_no_cargo_config(&cdir, &lbl, &pol)?;
      for anc in cdir.ancestors().skip(1) {
        if !anc.starts_with(&active_confinement) {
          break;
        }
        check_no_cargo_config(anc, &format!("ancestor `{}`", anc.display()), &pol)?;
        if anc == active_confinement {
          break;
        }
      }
      let cap_cdir = cordis_fs::open_dir_nofollow(&cdir).map_err(|e| pol(format!("{lbl} unreadable: {e}")))?;
      if cap_cdir.symlink_metadata("build.rs").is_ok() {
        return Err(pol(format!("build.rs is forbidden in {lbl}")));
      }
      let mpath = inside(&cdir, &cdir.join("Cargo.toml"), &format!("{lbl} Cargo.toml"), "crate root")?;
      let parsed: CargoManifest = toml::from_str(&crate::cli::env::io::read_bounded_string_nofollow(&mpath, crate::cli::env::io::MAX_CONFIG_FILE_BYTES).map_err(|e| pol(e.to_string()))?)
        .map_err(|e| pol(format!("invalid {lbl} Cargo.toml: {e}")))?;
      if parsed.package.as_ref().and_then(|p| p.build.as_ref()).is_some_and(|b| !matches!(b, PackageBuild::Bool(false))) {
        return Err(pol(format!("custom package.build is forbidden in {lbl}")));
      }
      if parsed.lib.as_ref().and_then(|l| l.proc_macro) == Some(true) {
        return Err(pol(format!("proc-macro crates are forbidden in {lbl}")));
      }
      if cdir == root
        && let Some(ref ws) = parsed.workspace
        && let Some(ref members) = ws.members
      {
        for raw in members {
          if has_traversal_or_abs(Path::new(raw)) {
            return Err(pol(format!("workspace member `{raw}` escapes {scope_label}")));
          }
        }
        if !members.is_empty() {
          for md in load_workspace_manifests(&cdir, &ws.exclude, members, &pol)? {
            let c = inside(&cdir, &md, &format!("workspace member `{}`", md.display()), "workspace root")?;
            if !visited.contains(&c) {
              queue.push_back(c);
            }
          }
        }
      }
      let mut deps = Vec::new();
      collect_local_path_deps(&parsed, cdir == root, &mut deps);
      for (dlbl, dp) in deps {
        let dep_joined = cdir.join(&dp);
        let c = match canonicalize_under_canon_root(&active_confinement, &dep_joined, true) {
          Ok(c) => c,
          Err(ConfineError::Escapes) => {
            if active_confinement == confinement_root
              && let Some((sdk_ws, sdk_dir)) = verified_local_cordis_sdk_dep(&root, &dep_joined, home.as_deref())
            {
              allowed_sdk_ws = Some(sdk_ws);
              sdk_dir
            } else {
              return Err(pol(format!("{dlbl} escapes {scope_label}")));
            }
          }
          Err(ConfineError::BaseIo(err) | ConfineError::TargetIo(err)) => return Err(pol(format!("{dlbl} unreadable: {err}"))),
        };
        if !visited.contains(&c) {
          queue.push_back(c);
        }
      }
      if active_confinement == confinement_root && !ws_path_deps.is_empty() {
        let mut ws_inherited = Vec::new();
        collect_workspace_inherited_deps(&parsed, &mut ws_inherited);
        for (dlbl, dep_key) in ws_inherited {
          if let Some(dp) = ws_path_deps.get(&dep_key) {
            let c = inside(confinement_root, &confinement_root.join(dp), &format!("{dlbl} (workspace.dependencies)"), scope_label)?;
            if !visited.contains(&c) {
              queue.push_back(c);
            }
          }
        }
      }
    }
    Ok(())
  }

  pub fn is_allowed_preset_compiler(program: &str) -> bool {
    matches!(program, "cargo" | "tinygo" | "wit-bindgen-go" | "componentize-py" | "wit-bindgen" | "clang" | "clang++" | "jco" | "tsc")
  }

  pub fn validate_polyglot_plugin_source(spec: &ResolvedPluginBuild, steps: &[Vec<String>]) -> Result<()> {
    let pol = |r: String| BuildError::Policy(PluginPolicyError { path: format!("{} ({})", spec.id, spec.source_dir.display()), reason: r });
    for step in steps {
      let Some(prog) = step.first() else {
        return Err(pol("preset build step cannot be empty".into()));
      };
      if prog.contains('/') || prog.contains('\\') || !is_allowed_preset_compiler(prog) {
        return Err(pol(format!("preset build command {prog:?} is not an allowed bare host compiler binary; set an explicit `build: [...]` in cordis.yml for custom tools")));
      }
    }
    let root = std::fs::canonicalize(&spec.source_dir).map_err(|e| pol(format!("cannot canonicalize plugin source dir: {e}")))?;
    if !root.is_dir() {
      return Err(pol("plugin source path is not a directory".into()));
    }
    for rel in ["wit", "wit/world.wit", "cordis-plugin.wit", "wit/cordis-plugin.wit"] {
      let cand = spec.source_dir.join(rel);
      if std::fs::symlink_metadata(&cand).is_ok() {
        canonicalize_under_canon_root(&root, &cand, true).map_err(|e| match e {
          ConfineError::Escapes => pol(format!("WIT path `{rel}` escapes plugin source directory")),
          ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("WIT path `{rel}` unreadable: {err}")),
        })?;
      }
    }
    if spec.toolchain == PluginToolchain::TypeScript {
      parse_ts_out_dir(&spec.source_dir).map_err(pol)?;
    }
    Ok(())
  }

  pub fn atomic_write_wasm(dest: &Path, bytes: &[u8]) -> Result<()> {
    validate_wasm_component_header(Some(dest), bytes).map_err(|e| bctx("invalid WASM component", e))?;
    write_file_atomic(dest, bytes, "wasm artifact").map_err(bmsg)
  }
  pub fn atomic_write_wasm_signature(dest: &Path, env: &WasmSignatureEnvelope) -> Result<PathBuf> {
    let sp = WasmSignatureEnvelope::sidecar_path_for(dest);
    write_file_atomic(&sp, &env.to_postcard().map_err(bmsg)?, "wasm signature").map_err(bmsg)?;
    Ok(sp)
  }

  pub fn resolve_plugin_builds(base: &Path, cfgs: &[PluginBuildConfig], opts: &BuildRunOptions) -> Result<Vec<ResolvedPluginBuild>> {
    let join = |p: &str| resolve_relative_path(base, p);
    cfgs
      .iter()
      .enumerate()
      .map(|(i, c)| {
        c.validate()?;
        let (source_dir, output_path) = (join(&c.source), join(&c.output));
        let world = validate_wit_world(c.world.as_deref().or(opts.world.as_deref()).unwrap_or(DEFAULT_WIT_WORLD)).map_err(bmsg)?.to_string();
        let (tc, steps, def_cargo, preset) = if c.build.is_empty() {
          let tc = resolve_plugin_toolchain(c.toolchain, &source_dir)?;
          let st = preset_build_steps(tc, &source_dir, &opts.target, &world, opts.release, &output_path);
          (tc, st, matches!(tc, PluginToolchain::Auto | PluginToolchain::Rust), true)
        } else {
          let tc = match c.toolchain {
            Some(PluginToolchain::Auto) | None => detect_plugin_toolchain(&source_dir).unwrap_or(PluginToolchain::Auto),
            Some(tc) => tc,
          };
          (tc, vec![c.build.clone()], false, false)
        };
        let explicit_id = c.id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(String::from);
        let id = explicit_id.clone().unwrap_or_else(|| format!("plugin-{i}"));
        Ok(ResolvedPluginBuild {
          id,
          explicit_id,
          source_dir,
          toolchain: tc,
          sign_key_path: c.sign_key.as_deref().or(opts.sign_key.as_deref()).map(join),
          watch_ignore: c.watch_ignore.clone(),
          ignore_dirs: c.ignore_dirs.clone(),
          watch_extensions: c.watch_extensions.clone(),
          output_path,
          artifact_path: c.artifact.as_deref().map(join),
          command_steps: steps,
          uses_default_cargo: def_cargo,
          uses_preset_build: preset,
          target: opts.target.clone(),
          world,
          release: opts.release,
        })
      })
      .collect()
  }

  pub async fn build_single_plugin_with_signing(spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>) -> Result<PluginBuildSuccess> {
    build_single_plugin_with_signing_and_env(spec, cli_key, None).await
  }

  fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
      return false;
    };
    if !meta.is_file() {
      return false;
    }
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
      true
    }
  }

  fn find_executable_in_dir(dir: &Path, prog: &str) -> Option<PathBuf> {
    let direct = dir.join(prog);
    if is_executable_file(&direct) {
      return Some(direct);
    }
    let ext = std::env::consts::EXE_SUFFIX;
    if !ext.is_empty() && !prog.ends_with(ext) {
      let with_ext = dir.join(format!("{prog}{ext}"));
      if is_executable_file(&with_ext) {
        return Some(with_ext);
      }
    }
    #[cfg(windows)]
    if !prog.ends_with(".cmd") {
      let with_cmd = dir.join(format!("{prog}.cmd"));
      if is_executable_file(&with_cmd) {
        return Some(with_cmd);
      }
    }
    None
  }

  fn resolve_js_tool_program(prog: &str, spec: &ResolvedPluginBuild, env_map: Option<&BTreeMap<String, String>>) -> PathBuf {
    let host_path = if spec.uses_preset_build { std::env::var_os("PATH") } else { env_map.and_then(|m| m.get("PATH")).map(std::ffi::OsString::from).or_else(|| std::env::var_os("PATH")) };
    if let Some(p) = host_path
      && std::env::split_paths(&p).any(|dir| find_executable_in_dir(&dir, prog).is_some())
    {
      return PathBuf::from(prog);
    }
    if let Ok(root) = std::fs::canonicalize(&spec.source_dir)
      && let Ok(local_bin) = canonicalize_under_canon_root(&root, &spec.source_dir.join("node_modules/.bin"), true)
      && local_bin.is_dir()
      && let Some(cand) = find_executable_in_dir(&local_bin, prog)
      && let Ok(canon_bin) = canonicalize_under_canon_root(&root, &cand, true)
      && is_executable_file(&canon_bin)
    {
      return canon_bin;
    }
    PathBuf::from(prog)
  }

  pub async fn build_single_plugin_with_signing_and_env(spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>) -> Result<PluginBuildSuccess> {
    let start = Instant::now();
    if spec.uses_preset_build {
      validate_polyglot_plugin_source(spec, spec.command_steps())?;
    }
    if spec.uses_default_cargo {
      validate_rust_plugin_source(&spec.source_dir, &spec.id)?;
    }
    if let Some(dir) = non_empty_parent(&spec.output_path) {
      std::fs::create_dir_all(dir).map_err(|e| bctx("create output dir", e))?;
    }
    let cargo_target_root = spec.uses_default_cargo.then(|| resolve_cargo_target_root(spec, env_map));
    for step in spec.command_steps() {
      let Some((prog, args)) = step.split_first() else {
        continue;
      };
      let resolved_prog = if matches!(prog.as_str(), "jco" | "tsc") { resolve_js_tool_program(prog, spec, env_map) } else { PathBuf::from(prog) };
      let mut cmd = Command::new(&resolved_prog);
      cmd.args(args).current_dir(&spec.source_dir);
      if spec.uses_preset_build {
        apply_preset_build_env(&mut cmd, prog);
      } else if let Some(env) = env_map {
        for (k, v) in env {
          cmd.env(k, v);
        }
      }
      if spec.uses_default_cargo
        && prog == "cargo"
        && let Some(ref target_root) = cargo_target_root
      {
        cmd.env("CARGO_TARGET_DIR", target_root);
      }
      let out = cmd.output().await.map_err(|e| bmsg(format!("spawn `{prog}`: {e}")))?;
      if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = match (stderr.trim(), stdout.trim()) {
          ("", "") => out.status.to_string(),
          (e, "") => e.to_owned(),
          ("", o) => o.to_owned(),
          (e, o) => format!("{e}\n{o}"),
        };
        return Err(bmsg(format!("plugin {:?} failed (`{prog}`): {detail}", spec.id)));
      }
    }
    let src = if let Some(ref art) = spec.artifact_path {
      Some(art.clone())
    } else if spec.uses_default_cargo {
      let target_root = cargo_target_root.as_deref().expect("cargo target root computed for default cargo build");
      let dir = target_root.join(&spec.target).join(if spec.release { "release" } else { "debug" });
      let artifact = if let Some(expected_name) = resolve_cargo_wasm_filename(&spec.source_dir) {
        let expected = dir.join(&expected_name);
        if expected.is_file() {
          expected
        } else {
          return Err(bmsg(format!("expected .wasm artifact `{expected_name}` for {:?} not found in {}", spec.id, dir.display())));
        }
      } else {
        std::fs::read_dir(&dir)
          .ok()
          .into_iter()
          .flatten()
          .flatten()
          .map(|e| e.path())
          .find(|p| p.extension().and_then(|e| e.to_str()) == Some("wasm"))
          .ok_or_else(|| bmsg(format!("no .wasm artifact for {:?} in {}", spec.id, dir.display())))?
      };
      Some(artifact)
    } else {
      None
    };
    let bytes = match src {
      Some(p) => {
        let b = crate::cli::env::io::read_bounded_bytes(&p, crate::cli::env::io::MAX_WASM_FILE_BYTES).map_err(|e| bctx("read artifact", e))?;
        atomic_write_wasm(&spec.output_path, &b)?;
        b
      }
      None => {
        let b = crate::cli::env::io::read_bounded_bytes(&spec.output_path, crate::cli::env::io::MAX_WASM_FILE_BYTES).map_err(|e| bctx("read output", e))?;
        validate_wasm_component_header(Some(&spec.output_path), &b).map_err(bmsg)?;
        b
      }
    };
    let sk = match (&spec.sign_key_path, cli_key) {
      (Some(p), _) => {
        validate_secret_key_permissions(p).map_err(bmsg)?;
        Some(Arc::new(load_secret_key(p).map_err(bmsg)?))
      }
      (None, k) => k,
    };
    let signed = if let Some(key) = sk {
      let plugin_name = resolve_wasm_signing_plugin_name(&spec.output_path, None, spec.explicit_id.as_deref());
      atomic_write_wasm_signature(&spec.output_path, &WasmSignatureEnvelope::sign(&key, &bytes, plugin_name).map_err(bmsg)?)?;
      true
    } else {
      false
    };
    Ok(PluginBuildSuccess { id: spec.id.clone(), output_path: spec.output_path.clone(), bytes: bytes.len(), duration_ms: start.elapsed().as_millis() as u64, signed })
  }

  pub async fn build_all_plugins_with_signing_and_env(
    specs: &[ResolvedPluginBuild], jobs: Option<usize>, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>,
  ) -> BuildSummary {
    let sem = Arc::new(Semaphore::new(jobs.unwrap_or_else(|| std::thread::available_parallelism().map_or(2, |n| n.get())).max(1)));
    let shared_env = env_map.map(|m| Arc::new(m.clone()));
    let hs: Vec<_> = specs
      .iter()
      .cloned()
      .map(|spec| {
        let (sem, key, env) = (Arc::clone(&sem), cli_key.clone(), shared_env.clone());
        tokio::spawn(async move {
          let _p = sem.acquire_owned().await.expect("semaphore");
          let step_env = if spec.uses_preset_build { None } else { env.as_deref() };
          match build_single_plugin_with_signing_and_env(&spec, key, step_env).await {
            Ok(ok) => PluginBuildOutcome::Success(ok),
            Err(error) => PluginBuildOutcome::Failed { id: spec.id, error },
          }
        })
      })
      .collect();
    let mut outcomes = Vec::with_capacity(hs.len());
    for h in hs {
      outcomes.push(h.await.unwrap_or_else(|e| PluginBuildOutcome::Failed { id: "<task>".into(), error: bmsg(e) }));
    }
    BuildSummary { outcomes }
  }

  fn prepare_builds(
    path: &str, opts: &BuildRunOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)],
  ) -> Result<(Vec<ResolvedPluginBuild>, Option<Arc<MlDsa65SecretKey>>)> {
    let p = Path::new(path);
    let base = parent_dir_or_dot(p);
    let resolved = resolve_config_sync(p, env, env_prefix, config_overrides).map_err(bmsg)?;
    let specs = resolve_plugin_builds(base, &extract_plugin_builds(&resolved.value)?, opts)?;
    let key = opts
      .sign_key
      .as_deref()
      .map(|k| {
        let p = Path::new(k);
        validate_secret_key_permissions(p)?;
        load_secret_key(p).map(Arc::new)
      })
      .transpose()
      .map_err(bmsg)?;
    Ok((specs, key))
  }

  #[cfg(feature = "hmr")]
  pub fn format_hmr_reload_event(event: &ReloadEvent) -> Option<(bool, String)> {
    match event {
      ReloadEvent::Reloaded { path, plugin_name, replaced_fibers } => Some((false, format!("HMR reloaded {plugin_name} ({path}, {replaced_fibers} fiber(s))"))),
      ReloadEvent::Failed { path, error } => Some((true, format!("HMR reload failed [{:?}:{}] ({path}): {}", error.phase, error.plugin_name, error.message))),
      _ => None,
    }
  }

  #[cfg(feature = "hmr")]
  fn log_hmr_reload_events(events: &[ReloadEvent]) {
    for ev in events {
      if let Some((is_err, line)) = format_hmr_reload_event(ev) {
        if is_err {
          eprintln!("{line}");
        } else {
          println!("{line}");
        }
      }
    }
  }

  fn print_build_summary(sum: &BuildSummary) {
    for o in &sum.outcomes {
      match o {
        PluginBuildOutcome::Success(s) => println!("Built {} -> {} ({} bytes, {}ms{})", s.id, s.output_path.display(), s.bytes, s.duration_ms, if s.signed { ", signed" } else { "" }),
        PluginBuildOutcome::Failed { id, error } => eprintln!("Failed to build {id}: {error}"),
      }
    }
  }

  pub fn format_build_summary_json(sum: &BuildSummary) -> Result<String> {
    #[derive(serde::Serialize)]
    #[serde(tag = "status", rename_all = "lowercase")]
    enum BuildOutcomeJson<'a> {
      Success { id: &'a str, output_path: std::borrow::Cow<'a, str>, bytes: usize, duration_ms: u64, signed: bool },
      Failed { id: &'a str, error: String },
    }
    #[derive(serde::Serialize)]
    struct BuildSummaryJson<'a> {
      ok: bool,
      outcomes: Vec<BuildOutcomeJson<'a>>,
    }
    let outcomes = sum
      .outcomes
      .iter()
      .map(|o| match o {
        PluginBuildOutcome::Success(s) => BuildOutcomeJson::Success { id: &s.id, output_path: s.output_path.to_string_lossy(), bytes: s.bytes, duration_ms: s.duration_ms, signed: s.signed },
        PluginBuildOutcome::Failed { id, error } => BuildOutcomeJson::Failed { id, error: error.to_string() },
      })
      .collect();
    serde_json::to_string_pretty(&BuildSummaryJson { ok: sum.all_succeeded(), outcomes }).map_err(bmsg)
  }

  pub async fn run_build(opts: &BuildOptions, env_map: &BTreeMap<String, String>) -> Result<i32> {
    let env = load_cli_env_for_config_with_process_env(&opts.path, &opts.env, env_map).map_err(|e| bctx("failed to load .env files", e))?;
    run_build_with_cli_env(opts, &env, opts.env.env_prefix.as_deref(), &opts.config_overrides).await
  }

  fn filter_plugin_specs(specs: &mut Vec<ResolvedPluginBuild>, plugins: &[String], config_path: &str) -> Result<()> {
    if plugins.is_empty() {
      return Ok(());
    }
    let available: HashSet<&str> = specs.iter().map(|s| s.id.as_str()).collect();
    let mut selected: HashSet<&str> = HashSet::with_capacity(plugins.len());
    for raw in plugins {
      let id = raw.trim();
      if id.is_empty() {
        return Err(bmsg("`--plugin` filter cannot be empty"));
      }
      if !available.contains(id) {
        let mut known: Vec<&str> = available.iter().copied().collect();
        known.sort_unstable();
        return Err(bmsg(format!("unknown plugin `{id}` in `{config_path}` (configured: {})", if known.is_empty() { "<none>".to_owned() } else { known.join(", ") })));
      }
      selected.insert(id);
    }
    specs.retain(|s| selected.contains(s.id.as_str()));
    Ok(())
  }

  pub async fn run_build_with_cli_env(opts: &BuildOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)]) -> Result<i32> {
    let (mut specs, key) = prepare_builds(&opts.path, &opts.build, env, env_prefix, config_overrides)?;
    filter_plugin_specs(&mut specs, &opts.plugins, &opts.path)?;
    if specs.is_empty() {
      if opts.json {
        println!("{}", format_build_summary_json(&BuildSummary::default())?);
      } else {
        println!("No plugin builds configured in {}", opts.path);
      }
      return Ok(0);
    }
    let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key, Some(env.loaded.env.as_map())).await;
    if opts.json {
      println!("{}", format_build_summary_json(&sum)?);
    } else {
      print_build_summary(&sum);
    }
    Ok(i32::from(!sum.all_succeeded()))
  }

  #[cfg(feature = "hmr")]
  struct HmrServerHandle {
    addr: std::net::SocketAddr,
    server: ntex::server::Server,
    system: ntex::rt::System,
    thread: Option<std::thread::JoinHandle<()>>,
  }

  #[cfg(feature = "hmr")]
  impl HmrServerHandle {
    async fn start(port: u16, ctrl: HmrHttpControl) -> Result<Self> {
      let bind_addr = loopback_bind_addr(port);
      let listener = std::net::TcpListener::bind(bind_addr).map_err(|e| bctx(&format!("bind HMR server on {bind_addr}"), e))?;
      let addr = listener.local_addr().map_err(bmsg)?;
      let (tx, rx) = tokio::sync::oneshot::channel::<std::result::Result<(ntex::server::Server, ntex::rt::System), String>>();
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
        .map_err(|e| bctx("spawn HMR server thread", e))?;
      let (server, system) = rx.await.map_err(|_| bmsg("HMR server thread terminated before ready"))?.map_err(bmsg)?;
      Ok(Self { addr, server, system, thread: Some(thread) })
    }

    async fn shutdown(mut self) {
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

  pub async fn run_dev_with_cli_env(opts: DevOptions, env: &CliEnvResult) -> Result<i32> {
    let mut signals = crate::runtime::worker::supervisor::ShutdownSignals::new().map_err(|e| bctx("register shutdown signals", e))?;
    run_dev_with_shutdown_and_cli_env(opts, env, async move {
      let _ = signals.recv().await;
    })
    .await
  }

  pub async fn run_dev_with_shutdown(opts: DevOptions, env_map: &BTreeMap<String, String>, shutdown: impl std::future::Future<Output = ()>) -> Result<i32> {
    let env = load_cli_env_for_config_with_process_env(&opts.config.path, &opts.env, env_map).map_err(|e| bctx("failed to load .env files", e))?;
    run_dev_with_shutdown_and_cli_env(opts, &env, shutdown).await
  }

  pub async fn run_dev_with_shutdown_and_cli_env(mut opts: DevOptions, env: &CliEnvResult, shutdown: impl std::future::Future<Output = ()>) -> Result<i32> {
    #[cfg(not(feature = "hmr"))]
    if opts.hmr_port_explicit {
      return Err(bmsg(format!("`--hmr-port {}` requires the `hmr` feature, which is not enabled in this build; rebuild with `--features hmr` or `--features full-services`", opts.hmr_port)));
    }
    if opts.config.mode.is_none() {
      opts.config.mode = Some(env.mode.clone());
    }
    let (mut specs, mut key) = prepare_builds(&opts.config.path, &opts.build, env, opts.config.env.env_prefix.as_deref(), &opts.config.config_overrides)?;
    let all_specs = if opts.plugins.is_empty() { Vec::new() } else { specs.clone() };
    filter_plugin_specs(&mut specs, &opts.plugins, &opts.config.path)?;
    if !opts.plugins.is_empty() && !opts.config.allow_unsigned_wasm {
      let selected_ids: HashSet<&str> = specs.iter().map(|s| s.id.as_str()).collect();
      let unselected: Vec<&ResolvedPluginBuild> = all_specs.iter().filter(|s| !selected_ids.contains(s.id.as_str())).collect();
      if !unselected.is_empty() {
        let base_dir = opts.config.base_url.as_ref().map_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), PathBuf::from);
        let trust_store = if opts.config.trust_keys.is_empty() { None } else { Some(load_trust_store_from_paths(&opts.config.trust_keys, Some(&base_dir)).map_err(bmsg)?) };
        let mut unsigned_ids = Vec::new();
        for u in unselected {
          if !u.output_path.is_file() {
            continue;
          }
          let valid = if let Some(ref store) = trust_store {
            let sig_path = WasmSignatureEnvelope::sidecar_path_for(&u.output_path);
            let wasm_bytes = crate::cli::env::io::read_bounded_bytes(&u.output_path, crate::cli::env::io::MAX_WASM_FILE_BYTES).ok();
            let sig_bytes = crate::cli::env::io::read_bounded_bytes(&sig_path, crate::cli::env::io::MAX_MANIFEST_FILE_BYTES).ok();
            match (wasm_bytes, sig_bytes) {
              (Some(wb), Some(sb)) => WasmSignatureEnvelope::from_postcard(&sb).ok().and_then(|env| store.verify_envelope(&wb, &env, None).ok()).is_some(),
              _ => false,
            }
          } else {
            false
          };
          if !valid {
            unsigned_ids.push(u.id.as_str());
          }
        }
        if !unsigned_ids.is_empty() {
          return Err(bmsg(format!(
            "unselected plugin(s) [{}] are excluded by `--plugin` and lack a valid ML-DSA-65 signature under configured `--trust-key`s; \
             remove `--plugin`, sign them with `cordis sign-wasm` and pass `--trust-key`, or pass `--allow-unsigned-wasm`",
            unsigned_ids.join(", ")
          )));
        }
      }
    }
    let mut extra_trust_keys = Vec::new();
    if !opts.skip_build && !specs.is_empty() && key.is_none() && !opts.config.allow_unsigned_wasm && specs.iter().any(|s| s.sign_key_path.is_none()) {
      let kp = MlDsa65Keypair::generate().map_err(|e| bctx("generate ephemeral dev signing key", e))?;
      extra_trust_keys.push(kp.public_key().clone());
      key = Some(Arc::new(kp.secret_key().clone()));
    }
    let env_map = env.loaded.env.as_map();
    let win = Duration::from_millis(opts.debounce_ms.max(10));
    let max_wait = win.saturating_mul(4);

    let fs = Fs::new();
    let _fs_mount = fs.mount("file:", Arc::new(LocalFs::new())).map_err(bmsg)?;

    // Arm plugin source watchers before the initial build so early edits during a failing
    // initial build or runtime boot are queued and never missed.
    let cap = specs.len().saturating_mul(4).clamp(64, 1024);
    let (tx, mut rx) = mpsc::channel::<usize>(cap);
    let overflow = Arc::new(AtomicBool::new(false));
    let fs_debounce_ms = (opts.debounce_ms / 4).clamp(10, 40);
    let mut ws = Vec::new();
    for (idx, sp) in specs.iter().enumerate() {
      if let Ok(canon) = std::fs::canonicalize(&sp.source_dir)
        && let Ok(url) = Url::from_directory_path(&canon)
      {
        let filter = try_source_watch_filter(sp.toolchain, sp.watch_extensions.clone(), sp.ignore_dirs.iter().cloned().collect(), &sp.watch_ignore)?;
        if let Ok(w) = fs.watch(url, WatchOptions { debounce_ms: Some(fs_debounce_ms), filter: Some(filter) }) {
          let tx_i = tx.clone();
          let ov_i = Arc::clone(&overflow);
          ws.push((
            w.clone(),
            w.on_change(move |_| {
              if let Err(mpsc::error::TrySendError::Full(_)) = tx_i.try_send(idx) {
                ov_i.store(true, Ordering::Release);
              }
            }),
          ));
        }
      }
    }
    drop(tx);
    type SourceWatchHandle = (Arc<cordis_fs::Watcher>, Box<dyn FnOnce() + Send>);
    let dispose_ws = |ws: &mut Vec<SourceWatchHandle>| {
      for (w, unsub) in ws.drain(..) {
        unsub();
        w.dispose();
      }
    };

    tokio::pin!(shutdown);
    if !opts.skip_build && !specs.is_empty() {
      let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key.clone(), Some(env_map)).await;
      print_build_summary(&sum);
      if !sum.all_succeeded() {
        let mut failed_indices: HashSet<usize> = sum.outcomes.iter().enumerate().filter_map(|(i, o)| matches!(o, PluginBuildOutcome::Failed { .. }).then_some(i)).collect();
        eprintln!("cordis dev: initial build failed; watching for source changes before booting runtime...");
        let mut deb = WatchDebouncer::with_limits(win, max_wait, specs.len().max(1));
        loop {
          if overflow.swap(false, Ordering::AcqRel) {
            deb.mark_overflow(Instant::now());
          }
          let ready = if let Some(deadline) = deb.deadline() {
            tokio::select! {
              () = &mut shutdown => {
                dispose_ws(&mut ws);
                return Ok(1);
              }
              msg = rx.recv() => match msg {
                Some(idx) => {
                  deb.push(idx, Instant::now());
                  None
                }
                None => {
                  dispose_ws(&mut ws);
                  return Ok(1);
                }
              },
              () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                deb.drain_ready(Instant::now())
              }
            }
          } else {
            tokio::select! {
              () = &mut shutdown => {
                dispose_ws(&mut ws);
                return Ok(1);
              }
              msg = rx.recv() => match msg {
                Some(idx) => {
                  deb.push(idx, Instant::now());
                  None
                }
                None => {
                  dispose_ws(&mut ws);
                  return Ok(1);
                }
              }
            }
          };
          let Some(batch) = ready else { continue };
          let mut indices: Vec<usize> = if batch.overflowed || overflow.swap(false, Ordering::AcqRel) {
            (0..specs.len()).collect()
          } else {
            let mut v = batch.items;
            v.extend(failed_indices.iter().copied());
            v.sort_unstable();
            v.dedup();
            v
          };
          indices.retain(|&i| i < specs.len());
          let rebuild_specs: Vec<ResolvedPluginBuild> = indices.iter().map(|&i| specs[i].clone()).collect();
          if rebuild_specs.is_empty() {
            continue;
          }
          let rsum = build_all_plugins_with_signing_and_env(&rebuild_specs, opts.build.jobs, key.clone(), Some(env_map)).await;
          print_build_summary(&rsum);
          for (&spec_idx, outcome) in indices.iter().zip(rsum.outcomes.iter()) {
            match outcome {
              PluginBuildOutcome::Success(_) => {
                failed_indices.remove(&spec_idx);
              }
              PluginBuildOutcome::Failed { .. } => {
                failed_indices.insert(spec_idx);
              }
            }
          }
          if failed_indices.is_empty() {
            break;
          }
        }
      }
    }

    let svc = match build_logger(&opts.config) {
      Ok(s) => s,
      Err(e) => {
        dispose_ws(&mut ws);
        return Err(bmsg(e));
      }
    };
    let rt = match NativeRuntime::boot_with_env_and_trust_keys(&opts.config, &svc.logger("cordis"), None, &extra_trust_keys).await {
      Ok(rt) => rt,
      Err(e) => {
        dispose_ws(&mut ws);
        return Err(bmsg(e));
      }
    };

    #[cfg(feature = "hmr")]
    let hmr = if !opts.no_hmr {
      let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), HmrConfig { debounce: win, max_wait, ..Default::default() });
      #[cfg(feature = "template")]
      hmr.bind_template_registry(rt.template_services());
      for p in rt.include().wasm_plugins().all() {
        let _ = hmr.register_with_reload_context(&p.path, p.component, (*p.manifest).clone(), Some(p.observer), p.reload_context);
      }
      Some(hmr)
    } else {
      None
    };

    #[cfg(feature = "hmr")]
    let hmr_server = if let Some(ref hmr) = hmr {
      let mut watch_candidates: Vec<PathBuf> = Vec::new();
      let cfg_path = Path::new(&opts.config.path);
      let cfg_base = parent_dir_or_dot(cfg_path);
      if let Ok(canon_base) = std::fs::canonicalize(cfg_base) {
        watch_candidates.push(canon_base);
      }
      for p in rt.include().wasm_plugins().all() {
        if let Some(parent) = non_empty_parent(&p.path)
          && let Ok(canon_parent) = std::fs::canonicalize(parent)
        {
          watch_candidates.push(canon_parent);
        }
      }
      watch_candidates.sort_by(|a, b| a.components().count().cmp(&b.components().count()).then_with(|| a.cmp(b)));
      let mut watched_dirs: HashSet<PathBuf> = HashSet::with_capacity(watch_candidates.len());
      for dir in watch_candidates {
        if dir.ancestors().any(|anc| watched_dirs.contains(anc)) {
          continue;
        }
        if let Ok(url) = Url::from_directory_path(&dir)
          && let Ok(watcher) = hmr.watch_dir(&fs, url)
        {
          #[cfg(feature = "template")]
          let _ = hmr.attach_child_template_watchers(&watcher, rt.include().children().into_iter().map(|(_, f)| f));
          #[cfg(not(feature = "template"))]
          let _ = watcher;
          watched_dirs.insert(dir);
        }
      }
      let ctrl = HmrHttpControl::new(hmr.clone());
      let srv = match HmrServerHandle::start(opts.hmr_port, ctrl).await {
        Ok(srv) => srv,
        Err(e) => {
          dispose_ws(&mut ws);
          hmr.dispose();
          rt.shutdown().await;
          return Err(e);
        }
      };
      println!("HMR server listening on http://{}", srv.addr);
      Some(srv)
    } else {
      None
    };

    #[cfg(not(feature = "hmr"))]
    if !opts.no_hmr {
      eprintln!("cordis dev warning: HMR is unavailable in this build (missing `hmr` feature); rebuild with `--features hmr` or `--features full-services` to enable hot reload");
    }

    let (sc, kc, jobs, live_env) = (specs, key, opts.build.jobs, rt.live_env());
    #[cfg(feature = "hmr")]
    let (hmr_bg, include_bg) = (hmr.clone(), rt.include().clone());
    #[cfg(not(feature = "hmr"))]
    let no_hmr_bg = opts.no_hmr;
    let task = tokio::spawn(async move {
      let deb = WatchDebouncer::with_limits(win, max_wait, sc.len().max(1));
      run_debounced_channel_loop(rx, overflow, deb, move |batch| {
        let (sc, kc, live_env) = (sc.clone(), kc.clone(), live_env.clone());
        #[cfg(feature = "hmr")]
        let (hmr_bg, include_bg) = (hmr_bg.clone(), include_bg.clone());
        async move {
          let dirty: Vec<_> = if batch.overflowed { sc } else { batch.items.into_iter().filter_map(|i| sc.get(i).cloned()).collect() };
          if !dirty.is_empty() {
            let dev_env = live_env.snapshot();
            let sum = build_all_plugins_with_signing_and_env(&dirty, jobs, kc, Some(dev_env.as_ref())).await;
            print_build_summary(&sum);
            #[cfg(feature = "hmr")]
            if let Some(ref hmr_bg) = hmr_bg {
              let mut rebuilt = Vec::new();
              for (outcome, spec) in sum.outcomes.iter().zip(dirty.iter()) {
                match outcome {
                  PluginBuildOutcome::Success(s) => rebuilt.push(s.output_path.to_string_lossy().into_owned()),
                  PluginBuildOutcome::Failed { id, error } => {
                    let canon_path = std::fs::canonicalize(&spec.output_path).unwrap_or_else(|_| spec.output_path.clone());
                    let path = canon_path.to_string_lossy().into_owned();
                    let env = hmr_bg.publish_event(ReloadEvent::Failed {
                      path: path.clone(),
                      error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: id.clone(), path, message: error.to_string(), fiber_ids: Vec::new() },
                    });
                    log_hmr_reload_events(std::slice::from_ref(&env.event));
                  }
                }
              }
              if !rebuilt.is_empty() {
                for p in include_bg.wasm_plugins().all() {
                  if hmr_bg.get_component(&p.path).is_none() {
                    let _ = hmr_bg.register(&p.path, p.component, (*p.manifest).clone(), Some(p.observer));
                  }
                }
                let events = hmr_bg.reload_paths(&rebuilt).await;
                log_hmr_reload_events(&events);
              }
            }
            #[cfg(not(feature = "hmr"))]
            if !no_hmr_bg && sum.outcomes.iter().any(|o| matches!(o, PluginBuildOutcome::Success(_))) {
              eprintln!("cordis dev warning: plugin(s) rebuilt, but HMR is unavailable in this build (missing `hmr` feature); restart `cordis` to apply changes or rebuild with `--features hmr`");
            }
          }
          true
        }
      })
      .await;
    });

    shutdown.await;
    task.abort();
    dispose_ws(&mut ws);
    #[cfg(feature = "hmr")]
    {
      if let Some(srv) = hmr_server {
        srv.shutdown().await;
      }
      if let Some(hmr) = hmr {
        hmr.dispose();
      }
    }
    rt.shutdown().await;
    Ok(0)
  }
}
#[cfg(feature = "builder")]
pub use build_impl::*;

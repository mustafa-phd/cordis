//! Native WASM plugin builder, dev watch loop, and automatic WASM/CSS hot reload (HMR).

fn is_default_ignored_watch_dir(seg: &str) -> bool {
  static SET: std::sync::LazyLock<std::collections::HashSet<&'static str>> = std::sync::LazyLock::new(|| crate::runtime::config::DEFAULT_IGNORED_WATCH_DIRS.iter().copied().collect());
  SET.contains(seg)
}

#[cfg(feature = "hmr")]
pub mod hmr {
  //! Automatic WASM plugin and CSS stylesheet hot reload for Cordis.
  use super::is_default_ignored_watch_dir;
  pub use crate::runtime::config::DEFAULT_IGNORED_WATCH_DIRS;
  pub use cordis_package_wasm::wire::services::server::POSTCARD_CONTENT_TYPE;
  pub use cordis_server::sse::SSE_CONTENT_TYPE;
  pub use http::{
    HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME, HmrHttpControl, HmrServerHandle, JS_CONTENT_TYPE, MAX_HMR_RELOAD_PATH_LEN, MAX_HMR_RELOAD_PATHS, loopback_bind_addr,
  };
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

  pub_structs! {
    #[derive(Debug, Clone)] pub struct HmrConfig { debounce: Duration, max_wait: Duration, max_pending: usize, channel_capacity: usize }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct ReloadError { phase: ReloadErrorPhase, plugin_name: String, path: String, message: String, #[serde(default)] fiber_ids: Vec<u64> }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct HmrEventEnvelope { seq: u64, timestamp_ms: u64, event: ReloadEvent }
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] pub struct HmrReloadRequest { paths: Vec<String> }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct HmrReloadResponse { results: Vec<ReloadEvent> }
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
  impl_err!(HmrError, s => {
    Self::ForbiddenNativeExtension(p) => |f: &mut fmt::Formatter<'_>| write!(f, "forbidden native ext: {}", p.display()),
    Self::Fs(e) => |f: &mut fmt::Formatter<'_>| write!(f, "fs error: {e}"),
    Self::WasmHost(e) => |f: &mut fmt::Formatter<'_>| write!(f, "wasm host error: {e}"),
    Self::Invalid(msg) => |f: &mut fmt::Formatter<'_>| f.write_str(msg),
  });

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(rename_all = "snake_case")]
  pub enum ReloadErrorPhase {
    Compile,
    SettleRollback,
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

    use super::{HmrConfig, HmrError, HmrEventEnvelope, ReloadError, ReloadErrorPhase, ReloadEvent, is_css_path, is_forbidden_native_extension, is_wasm_path};
    use crate::cli::env::io::{MAX_MANIFEST_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES};
    use crate::runtime::worker::debouncer::{WatchDebouncer, run_debounced_channel_loop};
    use cordis_core::now_epoch_ms;
    use cordis_fs::non_empty_parent;

    #[derive(Clone)]
    struct Entry {
      component: Component,
      generation: u64,
      manifest: Arc<WasmPluginManifest>,
      observer: Option<WasmPluginObserver>,
      digest: Blake3Hash,
      sig_digest: Option<Blake3Hash>,
      manifest_digest: Option<Blake3Hash>,
      reload_context: Option<crate::runtime::decl_support::decl::WasmDeclReloadContext>,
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

    type Binding = (Arc<Watcher>, Option<PathBuf>, Box<dyn FnOnce() + Send>);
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
    fn watcher_roots(watcher: &Watcher, cached_canon: Option<&Path>) -> (PathBuf, PathBuf) {
      match watcher.url().to_file_path() {
        Ok(p) => {
          let raw = normalize_watch_path(&p);
          let canonical = cached_canon.map(normalize_watch_path).unwrap_or_else(|| raw.clone());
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
        for (w, _, unsub) in watches {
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
        &self, path: impl AsRef<Path>, component: Component, manifest: WasmPluginManifest, observer: Option<WasmPluginObserver>,
        reload_context: Option<crate::runtime::decl_support::decl::WasmDeclReloadContext>,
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
        let existing_key = lock(&self.inner.plugins).get_key_value(p).map(|(k, _)| k.clone());
        let key = existing_key.unwrap_or_else(|| canon(p));
        let digest = hash_bounded_file(&key, limits.max_wasm_module_bytes).unwrap_or(Blake3Hash::ZERO);
        let sig_digest = hash_sidecar(&key);
        let manifest_digest = hash_manifest_sidecar(&key);
        lock(&self.inner.plugins).insert(key.clone(), Entry { component, generation: 1, manifest: Arc::new(manifest), observer, digest, sig_digest, manifest_digest, reload_context });
        Ok(key)
      }

      pub fn unregister(&self, path: impl AsRef<Path>) -> bool {
        let p = path.as_ref();
        if lock(&self.inner.plugins).remove(p).is_some() {
          return true;
        }
        let c = canon(p);
        c != p && lock(&self.inner.plugins).remove(&c).is_some()
      }

      pub fn get_component(&self, path: impl AsRef<Path>) -> Option<Component> {
        self.find(path.as_ref()).map(|(_, e)| e.component)
      }

      pub fn component_generation(&self, path: impl AsRef<Path>) -> Option<u64> {
        self.find(path.as_ref()).map(|(_, e)| e.generation)
      }

      pub fn latest_observer(&self, path: impl AsRef<Path>) -> Option<WasmPluginObserver> {
        self.find(path.as_ref()).and_then(|(_, e)| e.observer)
      }

      pub fn manifest(&self, path: impl AsRef<Path>) -> Option<Arc<WasmPluginManifest>> {
        self.find(path.as_ref()).map(|(_, e)| e.manifest)
      }

      fn find(&self, p: &Path) -> Option<(PathBuf, Entry)> {
        if let Some((k, v)) = lock(&self.inner.plugins).get_key_value(p) {
          return Some((k.clone(), v.clone()));
        }
        let c = canon(p);
        lock(&self.inner.plugins).get_key_value(&c).map(|(k, v)| (k.clone(), v.clone()))
      }

      async fn find_async(&self, p: &Path) -> Option<(PathBuf, Entry)> {
        if let Some((k, v)) = lock(&self.inner.plugins).get_key_value(p) {
          return Some((k.clone(), v.clone()));
        }
        let owned = p.to_path_buf();
        let c = tokio::task::spawn_blocking(move || canon(&owned)).await.unwrap_or_else(|_| p.to_path_buf());
        lock(&self.inner.plugins).get_key_value(&c).map(|(k, v)| (k.clone(), v.clone()))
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

      fn watch_dir_options(&self) -> WatchOptions {
        let filter = WatchFilter::Predicate(Arc::new(|rel: &str, is_dir: bool| {
          let norm = rel.replace('\\', "/");
          let t = norm.trim_start_matches("./").trim_start_matches('/');
          if t.split('/').any(super::is_default_ignored_watch_dir) {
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
        WatchOptions { filter: Some(filter), debounce_ms: Some(fs_debounce_ms) }
      }

      fn finish_watch_dir(&self, watcher: Arc<Watcher>, root: Option<PathBuf>) -> Arc<Watcher> {
        let (tx, overflow) = self.ensure_debounce_sender();
        let weak = Arc::downgrade(&self.inner);
        let closure_root = root.clone();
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
            let rel = closure_root.as_deref().and_then(|r| c.strip_prefix(r).ok()).unwrap_or_else(|| c.file_name().map(Path::new).unwrap_or(&c));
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
        lock(&self.inner.watches).push((Arc::clone(&watcher), root, unsub));
        #[cfg(feature = "template")]
        {
          if let Some(tpl_svc) = self.inner.ctx.get_service::<cordis_template::TemplateService>() {
            self.attach_template_watcher(Arc::clone(&watcher), tpl_svc.cache());
          }
          self.attach_existing_template_caches_to_watcher(&watcher);
        }
        watcher
      }

      pub fn watch_dir(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
        let input = dir.into();
        let root = fs.resolve(input.clone()).ok().filter(|u| u.scheme() == "file").and_then(|u| u.to_file_path().ok()).map(|p| canon(&p));
        let watcher = fs.watch_with(input, self.watch_dir_options()).map_err(HmrError::Fs)?;
        Ok(self.finish_watch_dir(watcher, root))
      }

      pub async fn watch_dir_async(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
        let input = dir.into();
        let raw_root = fs.resolve(input.clone()).ok().filter(|u| u.scheme() == "file").and_then(|u| u.to_file_path().ok());
        let root = match raw_root {
          Some(p) => tokio::task::spawn_blocking(move || canon(&p)).await.ok(),
          None => None,
        };
        let watcher = fs.watch_async_with(input, self.watch_dir_options()).await.map_err(HmrError::Fs)?;
        Ok(self.finish_watch_dir(watcher, root))
      }

      #[cfg(feature = "template")]
      fn template_invalidation_listener(&self, watcher: &Watcher) -> cordis_template::InvalidationListener {
        let (tx, overflow) = self.ensure_debounce_sender();
        let wptr = std::ptr::from_ref(watcher) as usize;
        let cached = lock(&self.inner.watches).iter().find(|(w, _, _)| Arc::as_ptr(w) as usize == wptr).and_then(|(_, r, _)| r.clone());
        let (raw_root, canonical_root) = watcher_roots(watcher, cached.as_deref());
        Arc::new(move |inv| {
          let norm_path = normalize_watch_path(&inv.path);
          let rel = norm_path.strip_prefix(&canonical_root).or_else(|_| norm_path.strip_prefix(&raw_root)).unwrap_or(&norm_path);
          if rel.components().any(|c| c.as_os_str().to_str().is_some_and(super::is_default_ignored_watch_dir)) {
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
      fn attach_template_watchers(&self, items: impl IntoIterator<Item = (usize, Arc<Watcher>, TemplateCacheArc)>) {
        let mut stale = Vec::new();
        for (cache_key, watcher, cache) in items {
          let watcher_key = Arc::as_ptr(&watcher) as usize;
          let tw = cordis_template::TemplateWatcher::attach(Arc::clone(&watcher), cache, Some(self.template_invalidation_listener(&watcher)));
          let mut map = lock(&self.inner.template_caches);
          if let Some(entry) = map.get_mut(&cache_key) {
            if let Some(prev) = entry.watchers.insert(watcher_key, tw) {
              stale.push(prev);
            }
          } else {
            stale.push(tw);
          }
        }
        stale.iter().for_each(cordis_template::TemplateWatcher::dispose);
      }

      #[cfg(feature = "template")]
      fn attach_existing_template_caches_to_watcher(&self, watcher: &Arc<Watcher>) {
        let wkey = Arc::as_ptr(watcher) as usize;
        let caches: Vec<_> = lock(&self.inner.template_caches).iter().filter(|(_, e)| !e.watchers.contains_key(&wkey)).map(|(&k, e)| (k, Arc::clone(&e.cache))).collect();
        self.attach_template_watchers(caches.into_iter().map(|(k, c)| (k, Arc::clone(watcher), c)));
      }

      #[cfg(feature = "template")]
      fn on_template_cache_added(&self, cache: TemplateCacheArc) {
        let ckey = Arc::as_ptr(&cache) as usize;
        let needs_attach = {
          let mut map = lock(&self.inner.template_caches);
          match map.get_mut(&ckey) {
            Some(e) => {
              let z = e.registry_refs == 0;
              e.registry_refs = e.registry_refs.saturating_add(1);
              z
            }
            None => {
              map.insert(ckey, TrackedTemplateCache { cache: Arc::clone(&cache), registry_refs: 1, watchers: HashMap::new() });
              true
            }
          }
        };
        if !needs_attach {
          return;
        }
        let existing: HashSet<usize> = lock(&self.inner.template_caches).get(&ckey).map(|e| e.watchers.keys().copied().collect()).unwrap_or_default();
        let watchers: Vec<Arc<Watcher>> = lock(&self.inner.watches).iter().filter(|(w, _, _)| !existing.contains(&(Arc::as_ptr(w) as usize))).map(|(w, _, _)| Arc::clone(w)).collect();
        self.attach_template_watchers(watchers.into_iter().map(|w| (ckey, w, Arc::clone(&cache))));
      }

      #[cfg(feature = "template")]
      fn on_template_cache_removed(&self, cache: TemplateCacheArc) {
        let ckey = Arc::as_ptr(&cache) as usize;
        let to_dispose = {
          let mut map = lock(&self.inner.template_caches);
          match map.get_mut(&ckey) {
            Some(e) if e.registry_refs > 1 => {
              e.registry_refs -= 1;
              Vec::new()
            }
            Some(e) if e.registry_refs == 1 => map.remove(&ckey).map(|e| e.watchers.into_values().collect()).unwrap_or_default(),
            _ => Vec::new(),
          }
        };
        to_dispose.iter().for_each(cordis_template::TemplateWatcher::dispose);
      }

      #[cfg(feature = "template")]
      pub fn bind_template_registry(&self, registry: &crate::runtime::decl_support::template_registry::TemplateServiceRegistry) {
        let reg_key = registry.identity_key();
        if lock(&self.inner.template_registry_unsubs).contains_key(&reg_key) {
          return;
        }
        let weak = Arc::downgrade(&self.inner);
        let (initial, unsub) = registry.subscribe(move |ev| {
          let Some(inner) = weak.upgrade() else { return };
          let hmr = WasmHmr { inner };
          match ev {
            crate::runtime::decl_support::template_registry::TemplateServiceEvent::Added(svc) => hmr.on_template_cache_added(svc.cache()),
            crate::runtime::decl_support::template_registry::TemplateServiceEvent::Removed(svc) => hmr.on_template_cache_removed(svc.cache()),
          }
        });
        let dup = {
          let mut unsubs = lock(&self.inner.template_registry_unsubs);
          if let std::collections::hash_map::Entry::Vacant(v) = unsubs.entry(reg_key) {
            v.insert(unsub);
            None
          } else {
            Some(unsub)
          }
        };
        if let Some(unsub) = dup {
          return unsub();
        }
        initial.into_iter().for_each(|svc| self.on_template_cache_added(svc.cache()));
      }

      #[cfg(feature = "template")]
      pub fn attach_template_watcher(&self, watcher: Arc<Watcher>, cache: TemplateCacheArc) {
        let (ckey, wkey) = (Arc::as_ptr(&cache) as usize, Arc::as_ptr(&watcher) as usize);
        if lock(&self.inner.template_caches).get(&ckey).is_some_and(|e| e.watchers.contains_key(&wkey)) {
          return;
        }
        let tw = cordis_template::TemplateWatcher::attach(Arc::clone(&watcher), Arc::clone(&cache), Some(self.template_invalidation_listener(&watcher)));
        let prev = lock(&self.inner.template_caches).entry(ckey).or_insert_with(|| TrackedTemplateCache { cache, registry_refs: 0, watchers: HashMap::new() }).watchers.insert(wkey, tw);
        if let Some(old) = prev {
          old.dispose();
        }
      }

      #[cfg(feature = "template")]
      pub fn attach_child_template_watchers<I: IntoIterator<Item = cordis_core::Fiber>>(&self, watcher: &Arc<Watcher>, children: I) -> usize {
        let root_key = self.inner.ctx.get_service::<cordis_template::TemplateService>().map(|svc| Arc::as_ptr(&svc.cache()) as usize);
        let (wkey, mut seen) = (Arc::as_ptr(watcher) as usize, HashSet::<usize>::new());
        for fiber in children {
          if let Some(svc) = fiber.ctx().get_service::<cordis_template::TemplateService>() {
            let cache = svc.cache();
            let ckey = Arc::as_ptr(&cache) as usize;
            let attached = lock(&self.inner.template_caches).get(&ckey).is_some_and(|e| e.watchers.contains_key(&wkey));
            if !attached && root_key != Some(ckey) && seen.insert(ckey) {
              self.attach_template_watcher(Arc::clone(watcher), cache);
            }
          }
        }
        seen.len()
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
        let canonicalized = tokio::task::spawn_blocking(move || targets.into_iter().map(|raw| (canon(&raw), raw)).collect::<Vec<_>>()).await.unwrap_or_default();
        let (mut seen, mut out) = (HashSet::new(), Vec::with_capacity(canonicalized.len()));
        for (c, raw) in canonicalized {
          let ev = if !seen.insert(c) { ReloadEvent::Skipped { path: raw.to_string_lossy().into_owned(), reason: "duplicate".into() } } else { self.reload_one(&raw, false).await };
          out.push(self.publish_event(ev).event);
        }
        out
      }

      async fn reload_one(&self, raw: &Path, skip_unchanged: bool) -> ReloadEvent {
        let s = raw.to_string_lossy().into_owned();
        if is_forbidden_native_extension(&s) || !is_wasm_path(&s) {
          return ReloadEvent::Skipped { path: s, reason: "non-.wasm or forbidden ext".into() };
        }
        let Some((key, e)) = self.find_async(raw).await else {
          return ReloadEvent::Skipped { path: s, reason: "not registered".into() };
        };
        let pstr = key.to_string_lossy().into_owned();
        let (loader, comps) = (&self.inner.loader, self.inner.ctx.components());
        let fallback_name = Some(e.manifest.name.trim()).filter(|n| !n.is_empty()).unwrap_or("wasm-plugin").to_owned();
        let (prep_key, prep_loader, prep_fallback, prep_rc, prep_manifest) = (key.clone(), loader.clone(), fallback_name.clone(), e.reload_context.clone(), Arc::clone(&e.manifest));
        let prep_res = tokio::task::spawn_blocking(move || {
          let (cur_sig, cur_man, sidecar_base) = (hash_sidecar(&prep_key), hash_manifest_sidecar(&prep_key), non_empty_parent(&prep_key));
          let resolved = if let Some(ref rc) = prep_rc {
            crate::runtime::decl_support::decl::resolve_wasm_manifest_for_path(
              &prep_key,
              &prep_fallback,
              &rc.decl,
              rc.base_dir.as_deref().or(sidecar_base),
              Some(&prep_loader),
              rc.preloaded_manifest.as_ref(),
            )
            .map(Arc::new)
            .map_err(|er| format!("{}: {}", er.0, er.1))
          } else {
            match crate::runtime::decl_support::decl::load_confined_sidecar_manifest(&prep_key, sidecar_base) {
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
          (cur_sig, cur_man, resolved)
        })
        .await;
        let Ok((cur_sig_digest, cur_manifest_digest, resolved_manifest)) = prep_res else {
          return ReloadEvent::Failed {
            path: pstr.clone(),
            error: ReloadError {
              phase: ReloadErrorPhase::Compile,
              plugin_name: fallback_name,
              path: pstr,
              message: format!("reload preparation task failed: {}", prep_res.unwrap_err()),
              fiber_ids: vec![],
            },
          };
        };
        let (sig_unchanged, manifest_unchanged) = (cur_sig_digest == e.sig_digest, cur_manifest_digest == e.manifest_digest);
        let effective_manifest = match resolved_manifest {
          Ok(m) => m,
          Err(message) => {
            if !manifest_unchanged && let Some(slot) = lock(&self.inner.plugins).get_mut(&key) {
              slot.manifest_digest = Some(Blake3Hash::ZERO);
            }
            return ReloadEvent::Failed { path: pstr.clone(), error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: fallback_name, path: pstr, message, fiber_ids: vec![] } };
          }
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
              Some(rc) => crate::runtime::include::merge_component_inject(&loader.resolve_manifest_inject(&effective_manifest), rc.decl_inject.clone()),
              None => crate::runtime::include::merge_component_inject(nc.inject_deps(), e.component.inject_deps().clone()),
            };
            nc.with_inject(new_inject)
          }
          Err(er) => return err(ReloadErrorPhase::Compile, er.to_string(), vec![]),
        };
        let fibers = match comps.try_replace(&e.component, new_comp.clone()) {
          Ok(fibers) => fibers,
          Err(er) => return err(ReloadErrorPhase::Compile, er.to_string(), vec![]),
        };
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
          (slot.component, slot.generation, slot.manifest, slot.observer, slot.digest, slot.sig_digest, slot.manifest_digest) =
            (new_comp, slot.generation + 1, effective_manifest, obs, digest, cur_sig_digest, cur_manifest_digest);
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
            let mut keys: Vec<PathBuf> = lock(&h.inner.plugins).keys().cloned().collect();
            keys.sort();
            for p in keys {
              let ev = h.reload_one(&p, false).await;
              h.publish_event(ev);
            }
            h.publish_event(ReloadEvent::FullReload { reason: "watch queue overflow".into() });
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
      hash_bounded_file(&wasm_signature_sidecar_path(wasm_path), MAX_SIGNATURE_FILE_BYTES)
    }

    fn hash_manifest_sidecar(wasm_path: &Path) -> Option<Blake3Hash> {
      let sidecar = cordis_package_wasm::find_wasm_sidecar_manifest(wasm_path)?;
      hash_bounded_file(&sidecar, MAX_MANIFEST_FILE_BYTES)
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

    use cordis_core::{Context, now_epoch_ms};
    use cordis_integrity::codec::encode_hex_lower;
    use cordis_integrity::{Blake3Hash, blake3_hash};
    use cordis_server::cookie::{CookieOptions, SameSite, parse_cookie_header_into};
    use cordis_server::sse::SseEvent;
    use cordis_server::{CompressionConfig, Request, Response, Server, ServerConfig, ServerError, async_middleware};
    use futures_util::stream;
    use tokio::sync::broadcast::error::RecvError;
    use url::{Host, Url};

    use super::watcher::WasmHmr;
    use super::{HmrError, HmrEventEnvelope, HmrReloadRequest, HmrReloadResponse, ReloadEvent, decode_postcard};

    pub const HMR_RELOAD_ROUTE: &str = "/hmr/reload";
    pub const HMR_EVENTS_ROUTE: &str = "/hmr/events";
    pub const HMR_CLIENT_ROUTE: &str = "/hmr/client.js";
    pub const HMR_SESSION_COOKIE_NAME: &str = "cordis_hmr_session";
    pub const JS_CONTENT_TYPE: &str = "application/javascript; charset=utf-8";
    pub const POSTCARD_CONTENT_TYPE: &str = cordis_package_wasm::wire::services::server::POSTCARD_CONTENT_TYPE;
    pub const MAX_HMR_RELOAD_PATHS: usize = 256;
    pub const MAX_HMR_RELOAD_PATH_LEN: usize = 4096;
    pub const MAX_HMR_SSE_SUBSCRIBERS: usize = 64;

    pub const fn loopback_bind_addr(port: u16) -> SocketAddr {
      SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    fn random_hex_token_32() -> Result<String, HmrError> {
      let mut bytes = [0u8; 32];
      getrandom::fill(&mut bytes).map_err(|e| HmrError::Invalid(format!("OS CSPRNG unavailable for HMR token generation: {e}")))?;
      Ok(encode_hex_lower(&bytes))
    }

    priv_structs! {
      #[derive(Clone)] pub struct HmrHttpControl { hmr: WasmHmr, auth_token: Arc<str>, auth_digest: Blake3Hash, events_cookie_token: Arc<str>, events_cookie_digest: Blake3Hash, sse_permits: Arc<tokio::sync::Semaphore> }
    }

    impl HmrHttpControl {
      pub fn try_new(hmr: WasmHmr) -> Result<Self, HmrError> {
        Self::try_with_token(hmr, random_hex_token_32()?)
      }

      pub fn try_with_token(hmr: WasmHmr, token: impl Into<String>) -> Result<Self, HmrError> {
        let token = token.into();
        let auth_digest = blake3_hash(token.as_bytes());
        let events_cookie_token = if token.is_empty() { String::new() } else { random_hex_token_32()? };
        let events_cookie_digest = blake3_hash(events_cookie_token.as_bytes());
        Ok(Self {
          hmr,
          auth_token: Arc::from(token),
          auth_digest,
          events_cookie_token: Arc::from(events_cookie_token),
          events_cookie_digest,
          sse_permits: Arc::new(tokio::sync::Semaphore::new(MAX_HMR_SSE_SUBSCRIBERS)),
        })
      }

      pub fn with_max_sse_subscribers(mut self, max: usize) -> Self {
        self.sse_permits = Arc::new(tokio::sync::Semaphore::new(max));
        self
      }

      pub fn new(hmr: WasmHmr) -> Self {
        Self::try_new(hmr).expect("OS CSPRNG unavailable for HMR token generation")
      }

      pub fn with_token(hmr: WasmHmr, token: impl Into<String>) -> Self {
        Self::try_with_token(hmr, token).expect("OS CSPRNG unavailable for HMR session cookie token generation")
      }

      pub fn auth_token(&self) -> &str {
        &self.auth_token
      }

      pub fn mount(&self, ctx: &Context, server: &Server) -> Result<Arc<cordis_server::FallbackHandle>, ServerError> {
        let ctrl = self.clone();
        server.fallback(
          ctx,
          async_middleware(move |req, res, _next| {
            let ctrl = ctrl.clone();
            async move {
              ctrl.handle_request(&req, &res).await?;
              Ok(None)
            }
          }),
        )
      }

      pub async fn handle_request(&self, req: &Request, res: &Response) -> Result<(), ServerError> {
        res.status(200);
        if !is_valid_loopback_request(req) {
          res.status(403).text("forbidden");
          return Ok(());
        }
        match (req.method(), req.path()) {
          ("GET" | "HEAD", HMR_CLIENT_ROUTE) => self.handle_client_js(req, res, req.method() == "HEAD"),
          ("GET", HMR_EVENTS_ROUTE) if self.has_bearer(req) || self.has_cookie(req) => {
            self.handle_events(req, res);
            Ok(())
          }
          ("POST", HMR_RELOAD_ROUTE) if self.has_bearer(req) => self.handle_reload(req, res).await,
          _ if !self.has_bearer(req) => {
            res.status(401).text("unauthorized");
            Ok(())
          }
          _ => {
            res.status(404).text("not found");
            Ok(())
          }
        }
      }
      fn verify_digest(expected_non_empty: bool, expected_digest: Blake3Hash, tok: &str) -> bool {
        expected_non_empty && !tok.is_empty() && expected_digest == blake3_hash(tok.as_bytes())
      }
      fn has_bearer(&self, req: &Request) -> bool {
        single_hdr(req, "authorization", 4096).is_some_and(|raw| {
          let s = raw.trim();
          s.len() >= 7 && s.is_char_boundary(7) && s[..7].eq_ignore_ascii_case("bearer ") && Self::verify_digest(!self.auth_token.is_empty(), self.auth_digest, s[7..].trim_start())
        })
      }
      fn has_cookie(&self, req: &Request) -> bool {
        let (mut bytes, mut pairs, mut cookies) = (0usize, 0usize, HashMap::new());
        for raw in req.headers().get_all("cookie") {
          bytes += raw.len();
          pairs += raw.split(';').filter(|s| s.contains('=')).count();
          if bytes > 4096 || pairs > 64 {
            return false;
          }
          parse_cookie_header_into(raw, &mut cookies);
        }
        cookies.get(HMR_SESSION_COOKIE_NAME).is_some_and(|tok| Self::verify_digest(!self.events_cookie_token.is_empty(), self.events_cookie_digest, tok))
      }
      fn handle_client_js(&self, req: &Request, res: &Response, head: bool) -> Result<(), ServerError> {
        if self.auth_token.is_empty() || self.events_cookie_token.is_empty() {
          res.status(401).text("unauthorized");
          return Ok(());
        }
        let opts = CookieOptions::new().with_path(HMR_EVENTS_ROUTE).with_same_site(SameSite::Strict);
        res.set_header("cache-control", "no-store");
        if res.set_cookie(HMR_SESSION_COOKIE_NAME, &self.events_cookie_token, &opts).is_err() {
          res.status(500).text("invalid cookie");
          return Ok(());
        }
        if head {
          apply_cors(res, req);
          res.no_content();
        } else {
          res.set_header("content-type", JS_CONTENT_TYPE).bytes(HMR_CLIENT_JS.as_bytes());
        }
        Ok(())
      }
      async fn handle_reload(&self, req: &Request, res: &Response) -> Result<(), ServerError> {
        let ct_ok = single_hdr(req, "content-type", 256).and_then(|r| r.split(';').next()).is_some_and(|m| m.trim().eq_ignore_ascii_case(POSTCARD_CONTENT_TYPE));
        if !ct_ok {
          res.status(415).text("requires application/x-postcard");
          return Ok(());
        }
        let body = match req.bytes().await {
          Ok(b) => b,
          Err(e) => {
            res.status(400).text(e.to_string());
            return Ok(());
          }
        };
        let parsed = if body.is_empty() {
          HmrReloadRequest::default()
        } else {
          match decode_postcard::<HmrReloadRequest>(&body) {
            Ok(v) => v,
            Err(e) => {
              res.status(400).text(e.to_string());
              return Ok(());
            }
          }
        };
        if parsed.paths.len() > MAX_HMR_RELOAD_PATHS {
          res.status(400).text(format!("too many reload paths (max {MAX_HMR_RELOAD_PATHS})"));
          return Ok(());
        }
        if parsed.paths.iter().any(|p| p.len() > MAX_HMR_RELOAD_PATH_LEN) {
          res.status(400).text(format!("reload path exceeds maximum length of {MAX_HMR_RELOAD_PATH_LEN} bytes"));
          return Ok(());
        }
        res.postcard(&HmrReloadResponse { results: self.hmr.reload_paths(&parsed.paths).await })?;
        Ok(())
      }

      fn handle_events(&self, req: &Request, res: &Response) {
        let Ok(permit) = Arc::clone(&self.sse_permits).try_acquire_owned() else {
          apply_cors(res, req);
          res.status(429).text("too many HMR event subscribers");
          return;
        };
        let (rx, seq) = (self.hmr.subscribe(), self.hmr.latest_seq());
        let body = stream::unfold((true, rx, seq, permit), |(first, mut rx, mut s, permit)| async move {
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
          Some((encode_sse(&env), (false, rx, s, permit)))
        });
        apply_cors(res, req);
        res.sse(body);
      }
    }

    fn apply_cors(res: &Response, req: &Request) {
      if let Some(o) = single_hdr(req, "origin", 128).map(str::trim).filter(|o| is_loopback(o, false)) {
        res.set_header("access-control-allow-origin", o).set_header("access-control-allow-credentials", "true").set_header("vary", "Origin");
      }
    }

    fn is_valid_loopback_request(req: &Request) -> bool {
      if !single_hdr(req, "host", 128).is_some_and(|h| {
        let h = h.trim();
        !h.is_empty() && !h.contains(['/', '?', '#', '@', '\\']) && is_loopback(&format!("http://{h}"), false)
      }) {
        return false;
      }
      let allow_ss = matches!((req.method(), req.path()), ("GET" | "HEAD", HMR_CLIENT_ROUTE) | ("GET", HMR_EVENTS_ROUTE));
      let (mut saw_ss, mut sfs_count) = (false, 0usize);
      for t in req.headers().get_all("sec-fetch-site") {
        sfs_count += 1;
        if sfs_count > 1 || t.len() > 32 {
          return false;
        }
        match t.trim().to_ascii_lowercase().as_str() {
          "same-origin" | "none" => {}
          "same-site" if allow_ss => saw_ss = true,
          _ => return false,
        }
      }
      let hdr_ok = [("origin", 128, false), ("referer", 2048, true)].into_iter().all(|(n, max, ap)| req.headers().get_all(n).into_iter().all(|s| s.len() <= max && is_loopback(s.trim(), ap)));
      hdr_ok && (!saw_ss || req.headers().has("origin") || req.headers().has("referer"))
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

    fn single_hdr<'a>(req: &'a Request, name: &str, max: usize) -> Option<&'a str> {
      let vals = req.headers().get_all(name);
      (vals.len() == 1 && vals[0].len() <= max).then(|| vals[0])
    }

    fn encode_sse(env: &HmrEventEnvelope) -> Result<SseEvent, ServerError> {
      #[derive(serde::Serialize)]
      #[serde(untagged)]
      enum EventFields<'a> {
        Connected { latest_seq: u64 },
        FullReload { reason: &'a str },
        Reloaded { path: &'a str, plugin_name: &'a str, replaced_fibers: usize },
        Failed { path: &'a str, error: &'a super::ReloadError },
        Skipped { path: &'a str, reason: &'a str },
        Custom { event: &'a str, payload: &'a str },
        CssUpdated { path: &'a str, href: &'a str, timestamp_ms: u64 },
      }
      #[derive(serde::Serialize)]
      struct SsePayload<'a> {
        seq: u64,
        timestamp_ms: u64,
        #[serde(rename = "type")]
        kind: &'static str,
        event: EventFields<'a>,
      }
      let event = match &env.event {
        ReloadEvent::Connected { latest_seq } => EventFields::Connected { latest_seq: *latest_seq },
        ReloadEvent::FullReload { reason } => EventFields::FullReload { reason },
        ReloadEvent::Reloaded { path, plugin_name, replaced_fibers } => EventFields::Reloaded { path, plugin_name, replaced_fibers: *replaced_fibers },
        ReloadEvent::Failed { path, error } => EventFields::Failed { path, error },
        ReloadEvent::Skipped { path, reason } => EventFields::Skipped { path, reason },
        ReloadEvent::Custom { event, payload } => EventFields::Custom { event, payload },
        ReloadEvent::CssUpdated { path, href, timestamp_ms } => EventFields::CssUpdated { path, href, timestamp_ms: *timestamp_ms },
      };
      let data = serde_json::to_string(&SsePayload { seq: env.seq, timestamp_ms: env.timestamp_ms, kind: env.event.event_type(), event }).unwrap_or_default();
      Ok(SseEvent::new().id(env.seq.to_string())?.event(env.event.event_type())?.data(data))
    }

    #[doc(hidden)]
    const HMR_CLIENT_JS: &str = include_str!("../assets/hmr_client.js");

    priv_structs! {
      pub struct HmrServerHandle { addr: SocketAddr, ctx: Context, server: Server }
    }

    impl HmrServerHandle {
      pub fn addr(&self) -> SocketAddr {
        self.addr
      }

      pub async fn start(port: u16, ctrl: HmrHttpControl) -> Result<Self, String> {
        let ctx = Context::new();
        let cfg = ServerConfig { host: "127.0.0.1".into(), port, compression: CompressionConfig::disabled(), workers: Some(1), ..ServerConfig::default() };
        let server = Server::start(&ctx, cfg).await.map_err(|e| format!("bind HMR server on {}: {e}", loopback_bind_addr(port)))?;
        if let Err(e) = ctrl.mount(&ctx, &server) {
          server.close().await;
          let _ = ctx.fiber().dispose().await;
          return Err(format!("mount HMR routes: {e}"));
        }
        Ok(Self { addr: loopback_bind_addr(server.port()), ctx, server })
      }

      pub async fn shutdown(self) {
        self.server.close().await;
        let _ = self.ctx.fiber().dispose().await;
      }
    }
  }
}

#[cfg(feature = "builder")]
mod build_impl {
  #[cfg(feature = "hmr")]
  use crate::builder::hmr::{HmrConfig, HmrHttpControl, HmrServerHandle, ReloadError, ReloadErrorPhase, ReloadEvent, WasmHmr};
  use crate::cli::env::loader::{CliEnvResult, load_cli_env_for_config_with_process_env};
  use crate::cli::{BuildOptions, CliOutputOptions, DevOptions};
  pub use crate::runtime::config::{BuildRunOptions, DEFAULT_IGNORED_WATCH_DIRS};
  use crate::runtime::config::{PluginBuildConfig, PluginPolicyError, PluginToolchain, extract_plugin_builds, validate_secret_key_permissions, validate_wit_world};
  use crate::runtime::decl_support::build_types::{DEFAULT_WIT_WORLD, MAX_CONFIG_FILE_BYTES, MAX_WASM_FILE_BYTES, load_secret_key, resolve_wasm_signing_plugin_name, write_file_atomic};
  use crate::runtime::diagnostics::integrity::load_trust_store_from_paths;
  use crate::runtime::include::resolve_config_sync;
  use crate::runtime::worker::debouncer::{next_debounced_batch, run_debounced_channel_loop};
  use crate::runtime::worker::{NativeRuntime, WatchDebouncer, build_logger};
  use cordis_fs::{ConfineError, Fs, GlobMatcher, LocalFs, WatchFilter, WatchOptions, canonicalize_under_canon_root, non_empty_parent, parent_dir_or_dot, resolve_relative_path};
  use cordis_integrity::{MlDsa65Keypair, MlDsa65SecretKey};
  use cordis_package_wasm::{WasmSignedEnvelope, decode_wasm_envelope, encode_wasm_envelope, sign_wasm_artifact, validate_wasm_component_header, verify_wasm_envelope, wasm_signature_sidecar_path};
  use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
  use std::fmt;
  use std::path::{Path, PathBuf};
  use std::process::Stdio;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::time::{Duration, Instant};
  use tokio::io::AsyncReadExt;
  use tokio::process::Command;
  use tokio::sync::{Semaphore, mpsc};
  use url::Url;
  type Result<T> = std::result::Result<T, BuildError>;

  const MAX_PLUGIN_MANIFESTS: usize = 128;
  pub const DEFAULT_BUILD_CMD_TIMEOUT: Duration = Duration::from_secs(600);
  const CARGO_METADATA_TIMEOUT: Duration = Duration::from_secs(30);
  pub const MAX_CMD_OUTPUT_BYTES: usize = 1024 * 1024;
  const PRESET_BUILD_HOST_ENV_ALLOWLIST: &[&str] =
    &["PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TERM", "SYSTEMROOT", "WINDIR", "RUSTUP_HOME", "CARGO_TARGET_DIR", "SSL_CERT_FILE", "SSL_CERT_DIR"];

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

  fn preset_build_host_env() -> impl Iterator<Item = (&'static str, std::ffi::OsString)> {
    PRESET_BUILD_HOST_ENV_ALLOWLIST.iter().filter_map(|&k| std::env::var_os(k).filter(|v| k != "CARGO_TARGET_DIR" || !v.is_empty()).map(|v| (k, v)))
  }

  async fn read_stream_bounded<R: tokio::io::AsyncRead + Unpin>(mut reader: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
      let n = reader.read(&mut chunk).await?;
      if n == 0 {
        break;
      }
      if out.len() < max_bytes {
        let take = n.min(max_bytes - out.len());
        out.extend_from_slice(&chunk[..take]);
      }
    }
    Ok(out)
  }

  pub async fn run_command_bounded(cmd: &mut Command, prog: &str, timeout: Duration, max_output_bytes: usize) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| bmsg(format!("spawn `{prog}`: {e}")))?;
    let stdout = child.stdout.take().ok_or_else(|| bmsg(format!("spawn `{prog}`: missing stdout pipe")))?;
    let stderr = child.stderr.take().ok_or_else(|| bmsg(format!("spawn `{prog}`: missing stderr pipe")))?;
    let fut = async {
      let (out_res, err_res, wait_res) = tokio::join!(read_stream_bounded(stdout, max_output_bytes), read_stream_bounded(stderr, max_output_bytes), child.wait());
      Ok::<_, std::io::Error>((wait_res?, out_res?, err_res?))
    };
    match tokio::time::timeout(timeout, fut).await {
      Ok(Ok(triple)) => Ok(triple),
      Ok(Err(e)) => Err(bmsg(format!("run `{prog}`: {e}"))),
      Err(_) => {
        let _ = child.kill().await;
        let _ = child.wait().await;
        Err(bmsg(format!("command `{prog}` timed out after {}ms", timeout.as_millis())))
      }
    }
  }

  fn read_std_bounded<R: std::io::Read>(mut r: R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    while let Ok(n) = r.read(&mut buf) {
      if n == 0 {
        break;
      }
      if out.len() < max_bytes {
        let take = n.min(max_bytes - out.len());
        out.extend_from_slice(&buf[..take]);
      }
    }
    out
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum BuildError {
    Policy(PluginPolicyError),
    Message(String),
  }
  impl_err!(BuildError, s => {
    Self::Policy(e) => |f: &mut std::fmt::Formatter<'_>| write!(f, "{e}"),
    Self::Message(m) => |f: &mut std::fmt::Formatter<'_>| f.write_str(m),
  });
  impl From<PluginPolicyError> for BuildError {
    fn from(e: PluginPolicyError) -> Self {
      Self::Policy(e)
    }
  }

  pub_structs! {
    #[derive(Debug, Clone)]
    pub struct ResolvedPluginBuild {
      id: String, explicit_id: Option<String>, source_dir: PathBuf, toolchain: PluginToolchain, sign_key_path: Option<PathBuf>,
      watch_ignore: Vec<String>, ignore_dirs: Vec<String>, watch_extensions: Vec<String>, output_path: PathBuf, artifact_path: Option<PathBuf>,
      command_steps: Vec<Vec<String>>, uses_default_cargo: bool, uses_preset_build: bool, target: String, release: bool,
    }
    #[derive(Debug, Clone)] pub struct PluginBuildSuccess { id: String, output_path: PathBuf, bytes: usize, duration_ms: u64, signed: bool }
    #[derive(Debug, Clone, Default)] pub struct BuildSummary { outcomes: Vec<PluginBuildOutcome> }
  }
  impl ResolvedPluginBuild {
    pub fn command_steps(&self) -> &[Vec<String>] {
      &self.command_steps
    }
  }
  impl BuildSummary {
    pub fn all_succeeded(&self) -> bool {
      self.outcomes.iter().all(|o| matches!(o, PluginBuildOutcome::Success(_)))
    }
  }

  #[derive(Debug, Clone)]
  pub enum PluginBuildOutcome {
    Success(PluginBuildSuccess),
    Failed { id: String, error: BuildError },
  }

  fn argv(s: &str) -> Vec<String> {
    s.split_whitespace().map(ToString::to_string).collect()
  }

  priv_structs! {
    #[derive(serde::Deserialize)] struct CargoMetadata { packages: Vec<CargoMetaPackage>, workspace_root: PathBuf }
    #[derive(serde::Deserialize)] struct CargoMetaPackage { name: String, manifest_path: PathBuf, #[serde(default)] targets: Vec<CargoMetaTarget>, #[serde(default)] dependencies: Vec<CargoMetaDep> }
    #[derive(serde::Deserialize)] struct CargoMetaTarget { name: String, #[serde(default)] kind: Vec<String> }
    #[derive(serde::Deserialize)] struct CargoMetaDep { name: String, path: Option<PathBuf> }
  }

  fn run_cargo_metadata(manifest_path: &Path) -> std::result::Result<CargoMetadata, String> {
    let cargo = std::env::var_os("CARGO").filter(|v| !v.is_empty()).unwrap_or_else(|| "cargo".into());
    let mut cmd = std::process::Command::new(cargo);
    cmd.env_clear().envs(preset_build_host_env());
    cmd.args(["metadata", "--no-deps", "--format-version", "1", "--manifest-path"]).arg(manifest_path).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn cargo metadata: {e}"))?;
    let stdout = child.stdout.take().ok_or_else(|| "cargo metadata missing stdout".to_owned())?;
    let stderr = child.stderr.take().ok_or_else(|| "cargo metadata missing stderr".to_owned())?;
    let t_out = std::thread::spawn(move || read_std_bounded(stdout, MAX_CMD_OUTPUT_BYTES * 4));
    let t_err = std::thread::spawn(move || read_std_bounded(stderr, MAX_CMD_OUTPUT_BYTES));
    let deadline = Instant::now() + CARGO_METADATA_TIMEOUT;
    let status = loop {
      match child.try_wait() {
        Ok(Some(st)) => break st,
        Ok(None) if Instant::now() >= deadline => {
          let _ = child.kill();
          let _ = child.wait();
          return Err(format!("cargo metadata timed out after {}s", CARGO_METADATA_TIMEOUT.as_secs()));
        }
        Ok(None) => std::thread::sleep(Duration::from_millis(5)),
        Err(e) => return Err(format!("wait cargo metadata: {e}")),
      }
    };
    let out_bytes = t_out.join().unwrap_or_default();
    let err_bytes = t_err.join().unwrap_or_default();
    if !status.success() {
      return Err(format!("cargo metadata failed: {}", String::from_utf8_lossy(&err_bytes).trim()));
    }
    serde_json::from_slice(&out_bytes).map_err(|e| format!("parse cargo metadata JSON: {e}"))
  }

  pub fn detect_plugin_toolchain(dir: &Path) -> Option<PluginToolchain> {
    dir.join("Cargo.toml").is_file().then_some(PluginToolchain::Rust)
  }

  pub fn resolve_plugin_toolchain(cfg: Option<PluginToolchain>, dir: &Path) -> Result<PluginToolchain> {
    match cfg {
      Some(PluginToolchain::Auto) | None => detect_plugin_toolchain(dir)
        .ok_or_else(|| bmsg(format!("unable to auto-detect plugin toolchain in `{}`; specify `toolchain: rust` or configure an explicit `build: [...]` command in cordis.yml", dir.display()))),
      Some(tc) => Ok(tc),
    }
  }

  fn wasm_filename_from_pkg(pkg: &CargoMetaPackage) -> Option<String> {
    let name = pkg.targets.iter().find(|t| t.kind.iter().any(|k| k == "cdylib" || k == "lib")).map(|t| t.name.as_str()).unwrap_or(pkg.name.as_str()).trim();
    (!name.is_empty()).then(|| format!("{}.wasm", name.replace('-', "_")))
  }

  pub fn preset_build_steps(tc: PluginToolchain, target: &str, release: bool) -> Vec<Vec<String>> {
    match tc {
      PluginToolchain::Auto | PluginToolchain::Rust => vec![argv(&format!("cargo build --target {target}{}", if release { " --release" } else { "" }))],
    }
  }

  pub fn preset_required_binaries(tc: PluginToolchain) -> Vec<String> {
    let mut bins = Vec::new();
    for step in preset_build_steps(tc, "wasm32-wasip2", false) {
      if let Some(prog) = step.first()
        && !bins.iter().any(|b| b == prog)
      {
        bins.push(prog.clone());
      }
    }
    bins
  }

  fn allowed_watch_rel(rel_path: &str, extra_ignore: &HashSet<String>, ignore_matcher: Option<&GlobMatcher>) -> Option<String> {
    let norm = rel_path.replace('\\', "/");
    let t = norm.trim_start_matches("./").trim_start_matches('/');
    (!t.is_empty() && !t.split('/').any(|s| super::is_default_ignored_watch_dir(s) || extra_ignore.contains(s)) && !ignore_matcher.is_some_and(|m| m.is_match(t))).then(|| t.to_owned())
  }

  pub fn matches_source_watch_path_with_filters(rel_path: &str, tc: PluginToolchain, extra_ext: &[String], extra_ignore: &HashSet<String>, ignore_matcher: Option<&GlobMatcher>) -> bool {
    static RUST_NAMES: std::sync::LazyLock<HashSet<&'static str>> = std::sync::LazyLock::new(|| ["Cargo.toml", "Cargo.lock"].into_iter().collect());
    static RUST_EXTS: std::sync::LazyLock<HashSet<&'static str>> = std::sync::LazyLock::new(|| ["rs", "toml", "wit"].into_iter().collect());
    static AUTO_NAMES: std::sync::LazyLock<HashSet<&'static str>> = std::sync::LazyLock::new(|| {
      ["Cargo.toml", "Cargo.lock", "Makefile", "CMakeLists.txt", "go.mod", "go.sum", "pyproject.toml", "package.json", "tsconfig.json", "build.zig", "build.zig.zon"].into_iter().collect()
    });
    static AUTO_EXTS: std::sync::LazyLock<HashSet<&'static str>> = std::sync::LazyLock::new(|| {
      ["rs", "toml", "wit", "go", "py", "c", "h", "cc", "cpp", "cxx", "hpp", "zig", "ts", "mts", "cts", "js", "mjs", "cjs", "wat", "json", "yaml", "yml"].into_iter().collect()
    });
    let Some(t) = allowed_watch_rel(rel_path, extra_ignore, ignore_matcher) else { return false };
    let (names, exts) = match tc {
      PluginToolchain::Rust => (&*RUST_NAMES, &*RUST_EXTS),
      PluginToolchain::Auto => (&*AUTO_NAMES, &*AUTO_EXTS),
    };
    let p = Path::new(&t);
    if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| names.contains(n)) {
      return true;
    }
    let Some(ext) = p.extension().and_then(|e| e.to_str()) else { return false };
    if ext.len() <= 16 && ext.is_ascii() {
      let mut buf = [0u8; 16];
      for (dst, &src) in buf.iter_mut().zip(ext.as_bytes()) {
        *dst = src.to_ascii_lowercase();
      }
      if std::str::from_utf8(&buf[..ext.len()]).is_ok_and(|lower| exts.contains(lower)) {
        return true;
      }
    }
    extra_ext.iter().any(|e| e.trim().trim_start_matches('.').eq_ignore_ascii_case(ext))
  }

  fn try_source_watch_filter(tc: PluginToolchain, extra_ext: Vec<String>, extra_ignore: HashSet<String>, watch_ignore: &[String]) -> Result<WatchFilter> {
    let m = (!watch_ignore.is_empty()).then(|| GlobMatcher::try_new(watch_ignore).map_err(|e| bctx("invalid watch_ignore glob", e))).transpose()?;
    Ok(WatchFilter::Predicate(Arc::new(move |rel: &str, is_dir: bool| {
      if is_dir { allowed_watch_rel(rel, &extra_ignore, m.as_ref()).is_some() } else { matches_source_watch_path_with_filters(rel, tc, &extra_ext, &extra_ignore, m.as_ref()) }
    })))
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

  fn collect_override_paths_from_toml(text: &str, include_ws_deps: bool) -> Vec<(String, String)> {
    let Ok(val) = toml::from_str::<toml::Value>(text) else { return Vec::new() };
    let mut out = Vec::new();
    let push_tbl = |tbl: &toml::map::Map<String, toml::Value>, pfx: &str, out: &mut Vec<(String, String)>| {
      for (k, v) in tbl {
        if let Some(p) = v.get("path").and_then(toml::Value::as_str) {
          out.push((format!("{pfx} `{k}`"), p.to_owned()));
        }
      }
    };
    if let Some(patches) = val.get("patch").and_then(toml::Value::as_table) {
      for (src, tbl) in patches {
        if let Some(t) = tbl.as_table() {
          push_tbl(t, &format!("patch.{src}"), &mut out);
        }
      }
    }
    if let Some(rep) = val.get("replace").and_then(toml::Value::as_table) {
      push_tbl(rep, "replace", &mut out);
    }
    if include_ws_deps && let Some(ws_deps) = val.get("workspace").and_then(|w| w.get("dependencies")).and_then(toml::Value::as_table) {
      push_tbl(ws_deps, "workspace.dependencies", &mut out);
    }
    out
  }

  fn verified_local_cordis_sdk_dep(root: &Path, dep_raw: &Path, home: Option<&Path>) -> Option<(PathBuf, PathBuf)> {
    let canon_dep = std::fs::canonicalize(dep_raw).ok()?;
    if !canon_dep.is_dir() {
      return None;
    }
    let mpath = canonicalize_under_canon_root(&canon_dep, &canon_dep.join("Cargo.toml"), true).ok()?;
    let text = cordis_fs::read_bounded_string_nofollow(&mpath, MAX_CONFIG_FILE_BYTES).ok()?;
    let val: toml::Value = toml::from_str(&text).ok()?;
    if val.get("package").and_then(|p| p.get("name")).and_then(toml::Value::as_str) != Some("cordis-package-sdk") {
      return None;
    }
    for anc in root.ancestors().skip(1) {
      if home == Some(anc) {
        break;
      }
      if canon_dep.starts_with(anc)
        && let Ok(am) = canonicalize_under_canon_root(anc, &anc.join("Cargo.toml"), true)
        && let Ok(at) = cordis_fs::read_bounded_string_nofollow(&am, MAX_CONFIG_FILE_BYTES)
        && toml::from_str::<toml::Value>(&at).ok().and_then(|v| v.get("workspace").cloned()).is_some()
      {
        return Some((anc.to_path_buf(), canon_dep));
      }
    }
    None
  }

  /// Fail-closed pre-build gate for Rust plugin sources powered by `cargo metadata --no-deps`,
  /// enforcing `.cargo/config`, `build.rs`, `proc-macro`, symlink, and path-traversal containment.
  pub fn validate_rust_plugin_source(dir: &Path, id: &str) -> Result<()> {
    validate_rust_plugin_source_with_artifact(dir, id).map(|_| ())
  }

  fn validate_rust_plugin_source_with_artifact(dir: &Path, id: &str) -> Result<Option<String>> {
    let pol = |reason: String| BuildError::Policy(PluginPolicyError { path: format!("{id} ({})", dir.display()), reason });
    let root = std::fs::canonicalize(dir).map_err(|e| pol(format!("cannot canonicalize source dir: {e}")))?;
    if !root.is_dir() {
      return Err(pol("source path is not a directory".into()));
    }
    let home = std::env::var_os("HOME").and_then(|h| std::fs::canonicalize(h).ok());
    check_no_cargo_config(&root, &format!("crate `{}`", root.display()), &pol)?;
    for anc in root.ancestors().skip(1) {
      if home.as_deref() == Some(anc) {
        break;
      }
      check_no_cargo_config(anc, &format!("ancestor `{}`", anc.display()), &pol)?;
    }
    let inside = |base: &Path, t: &Path, lbl: &str, root_lbl: &str| -> Result<PathBuf> {
      canonicalize_under_canon_root(base, t, true).map_err(|e| match e {
        ConfineError::Escapes => pol(format!("{lbl} escapes {root_lbl}")),
        ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("{lbl} unreadable: {err}")),
      })
    };
    let root_manifest = inside(&root, &root.join("Cargo.toml"), &format!("crate `{}` Cargo.toml", root.display()), "crate root")?;
    let root_toml = cordis_fs::read_bounded_string_nofollow(&root_manifest, MAX_CONFIG_FILE_BYTES).map_err(|e| pol(e.to_string()))?;
    let meta = run_cargo_metadata(&root_manifest).map_err(pol)?;
    let ws_root = std::fs::canonicalize(&meta.workspace_root).unwrap_or_else(|_| meta.workspace_root.clone());
    let enclosing_ws = ws_root != root;
    let confinement_root = if enclosing_ws { ws_root.as_path() } else { root.as_path() };
    let scope_label = if enclosing_ws { "workspace root" } else { "plugin root" };

    let mut pkg_by_dir: HashMap<PathBuf, CargoMetaPackage> = HashMap::with_capacity(meta.packages.len());
    let index_pkgs = |pkgs: Vec<CargoMetaPackage>, map: &mut HashMap<PathBuf, CargoMetaPackage>| {
      for pkg in pkgs {
        if let Some(parent) = pkg.manifest_path.parent() {
          map.entry(std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf())).or_insert(pkg);
        }
      }
    };
    index_pkgs(meta.packages, &mut pkg_by_dir);

    let (mut visited, mut queue, mut allowed_sdk_ws) = (HashSet::new(), VecDeque::from([root.clone()]), None::<PathBuf>);
    if !enclosing_ws {
      queue.extend(pkg_by_dir.keys().filter(|&d| *d != root).cloned());
    } else if let Ok(ws_m) = inside(confinement_root, &ws_root.join("Cargo.toml"), "workspace Cargo.toml", scope_label)
      && let Ok(ws_text) = cordis_fs::read_bounded_string_nofollow(&ws_m, MAX_CONFIG_FILE_BYTES)
    {
      for (dlbl, dp) in collect_override_paths_from_toml(&ws_text, false) {
        queue.push_back(inside(confinement_root, &ws_root.join(&dp), &format!("workspace {dlbl}"), scope_label)?);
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
      for anc in cdir.ancestors().skip(1).take_while(|a| a.starts_with(&active_confinement)) {
        check_no_cargo_config(anc, &format!("ancestor `{}`", anc.display()), &pol)?;
        if anc == active_confinement {
          break;
        }
      }
      if cordis_fs::open_dir_nofollow(&cdir).map_err(|e| pol(format!("{lbl} unreadable: {e}")))?.symlink_metadata("build.rs").is_ok() {
        return Err(pol(format!("build.rs is forbidden in {lbl}")));
      }
      let mpath = inside(&cdir, &cdir.join("Cargo.toml"), &format!("{lbl} Cargo.toml"), "crate root")?;
      let text = if cdir == root { root_toml.clone() } else { cordis_fs::read_bounded_string_nofollow(&mpath, MAX_CONFIG_FILE_BYTES).map_err(|e| pol(e.to_string()))? };
      if !pkg_by_dir.contains_key(&cdir) {
        index_pkgs(run_cargo_metadata(&mpath).map_err(pol)?.packages, &mut pkg_by_dir);
      }
      if let Some(pkg) = pkg_by_dir.get(&cdir) {
        for tgt in &pkg.targets {
          if tgt.kind.iter().any(|k| k == "custom-build") {
            return Err(pol(format!("custom package.build is forbidden in {lbl}")));
          }
          if tgt.kind.iter().any(|k| k == "proc-macro") {
            return Err(pol(format!("proc-macro crates are forbidden in {lbl}")));
          }
        }
        let dep_paths = pkg
          .dependencies
          .iter()
          .filter_map(|d| d.path.as_ref().map(|p| (format!("dependency `{}`", d.name), p.clone())))
          .chain(collect_override_paths_from_toml(&text, cdir == root).into_iter().map(|(dlbl, dp)| (dlbl, cdir.join(dp))));
        for (dlbl, dep_raw) in dep_paths {
          let c = match canonicalize_under_canon_root(&active_confinement, &dep_raw, true) {
            Ok(c) => c,
            Err(ConfineError::Escapes) => {
              if active_confinement == confinement_root
                && let Some((sdk_ws, sdk_dir)) = verified_local_cordis_sdk_dep(&root, &dep_raw, home.as_deref())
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
      } else {
        for (dlbl, dp) in collect_override_paths_from_toml(&text, cdir == root) {
          let c = inside(&active_confinement, &cdir.join(dp), &dlbl, scope_label)?;
          if !visited.contains(&c) {
            queue.push_back(c);
          }
        }
      }
    }
    Ok(pkg_by_dir.get(&root).and_then(wasm_filename_from_pkg))
  }

  pub fn is_allowed_preset_compiler(program: &str) -> bool {
    matches!(program, "cargo")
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
    Ok(())
  }

  pub fn atomic_write_wasm(dest: &Path, bytes: &[u8]) -> Result<()> {
    validate_wasm_component_header(Some(dest), bytes).map_err(|e| bctx("invalid WASM component", e))?;
    write_file_atomic(dest, bytes, "wasm artifact").map_err(bmsg)
  }

  fn atomic_write_wasm_signature(dest: &Path, env: &WasmSignedEnvelope) -> Result<PathBuf> {
    let sp = wasm_signature_sidecar_path(dest);
    write_file_atomic(&sp, &encode_wasm_envelope(env).map_err(bmsg)?, "wasm signature").map_err(bmsg)?;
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
        let _ = validate_wit_world(c.world.as_deref().or(opts.world.as_deref()).unwrap_or(DEFAULT_WIT_WORLD)).map_err(bmsg)?;
        let (tc, steps, def_cargo, preset) = if c.build.is_empty() {
          let tc = resolve_plugin_toolchain(c.toolchain, &source_dir)?;
          let st = preset_build_steps(tc, &opts.target, opts.release);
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
          release: opts.release,
        })
      })
      .collect()
  }

  pub async fn build_single_plugin_with_signing(spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>) -> Result<PluginBuildSuccess> {
    build_single_plugin_with_signing_and_env(spec, cli_key, None).await
  }

  type ResolvedBuildStep = (PathBuf, String, Vec<String>);
  type PreparedBuildPlan = (Option<PathBuf>, Option<String>, Vec<ResolvedBuildStep>);

  pub async fn build_single_plugin_with_signing_and_env(spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>) -> Result<PluginBuildSuccess> {
    build_single_plugin_with_timeout(spec, cli_key, env_map, DEFAULT_BUILD_CMD_TIMEOUT, MAX_CMD_OUTPUT_BYTES).await
  }

  async fn build_single_plugin_with_timeout(
    spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>, cmd_timeout: Duration, max_output_bytes: usize,
  ) -> Result<PluginBuildSuccess> {
    let start = Instant::now();
    let (prep_spec, prep_env) = (spec.clone(), env_map.cloned());
    let (cargo_target_root, expected_wasm_name, resolved_steps) = tokio::task::spawn_blocking(move || -> Result<PreparedBuildPlan> {
      if prep_spec.uses_preset_build {
        validate_polyglot_plugin_source(&prep_spec, prep_spec.command_steps())?;
      }
      let expected_wasm_name = if prep_spec.uses_default_cargo { validate_rust_plugin_source_with_artifact(&prep_spec.source_dir, &prep_spec.id)? } else { None };
      if let Some(dir) = non_empty_parent(&prep_spec.output_path) {
        std::fs::create_dir_all(dir).map_err(|e| bctx("create output dir", e))?;
      }
      let cargo_target_root = prep_spec.uses_default_cargo.then(|| resolve_cargo_target_root(&prep_spec, prep_env.as_ref()));
      let steps = prep_spec.command_steps().iter().filter_map(|s| s.split_first().map(|(p, a)| (PathBuf::from(p), p.clone(), a.to_vec()))).collect();
      Ok((cargo_target_root, expected_wasm_name, steps))
    })
    .await
    .map_err(|e| bmsg(format!("build preparation task failed: {e}")))??;

    for (resolved_prog, prog, args) in resolved_steps {
      let mut cmd = Command::new(&resolved_prog);
      cmd.args(&args).current_dir(&spec.source_dir);
      if spec.uses_preset_build {
        cmd.env_clear().envs(preset_build_host_env());
      } else if let Some(env) = env_map {
        for (k, v) in env {
          if crate::cli::env::loader::is_dangerous_env_key(k) {
            if std::env::var_os(k).as_deref() != Some(std::ffi::OsStr::new(v)) {
              eprintln!("cordis warning: build skipping dangerous env key `{k}`");
            }
          } else {
            cmd.env(k, v);
          }
        }
      }
      if spec.uses_default_cargo
        && prog == "cargo"
        && let Some(ref target_root) = cargo_target_root
      {
        cmd.env("CARGO_TARGET_DIR", target_root);
      }
      let (status, out_bytes, err_bytes) = run_command_bounded(&mut cmd, &prog, cmd_timeout, max_output_bytes).await?;
      if !status.success() {
        let (e, o) = (String::from_utf8_lossy(&err_bytes), String::from_utf8_lossy(&out_bytes));
        let detail = match (e.trim(), o.trim()) {
          ("", "") => status.to_string(),
          (e, "") => e.to_owned(),
          ("", o) => o.to_owned(),
          (e, o) => format!("{e}\n{o}"),
        };
        return Err(bmsg(format!("plugin {:?} failed (`{prog}`): {detail}", spec.id)));
      }
    }
    let post_spec = spec.clone();
    let (byte_len, signed) = tokio::task::spawn_blocking(move || -> Result<(usize, bool)> {
      let src = if let Some(ref art) = post_spec.artifact_path {
        Some(art.clone())
      } else if post_spec.uses_default_cargo {
        let target_root = cargo_target_root.as_deref().ok_or_else(|| bmsg("cargo target root missing for default cargo build"))?;
        let dir = target_root.join(&post_spec.target).join(if post_spec.release { "release" } else { "debug" });
        let artifact = if let Some(expected_name) = expected_wasm_name {
          let expected = dir.join(&expected_name);
          expected.is_file().then_some(expected).ok_or_else(|| bmsg(format!("expected .wasm artifact `{expected_name}` for {:?} not found in {}", post_spec.id, dir.display())))?
        } else {
          std::fs::read_dir(&dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("wasm"))
            .ok_or_else(|| bmsg(format!("no .wasm artifact for {:?} in {}", post_spec.id, dir.display())))?
        };
        Some(artifact)
      } else {
        None
      };
      let bytes = match src {
        Some(p) => {
          let b = cordis_fs::read_bounded_bytes(&p, MAX_WASM_FILE_BYTES).map_err(|e| bctx("read artifact", e))?;
          atomic_write_wasm(&post_spec.output_path, &b)?;
          b
        }
        None => {
          let b = cordis_fs::read_bounded_bytes(&post_spec.output_path, MAX_WASM_FILE_BYTES).map_err(|e| bctx("read output", e))?;
          validate_wasm_component_header(Some(&post_spec.output_path), &b).map_err(bmsg)?;
          b
        }
      };
      let sk = match (&post_spec.sign_key_path, cli_key) {
        (Some(p), _) => {
          validate_secret_key_permissions(p).map_err(bmsg)?;
          Some(Arc::new(load_secret_key(p).map_err(bmsg)?))
        }
        (None, k) => k,
      };
      let signed = if let Some(key) = sk {
        let plugin_name = resolve_wasm_signing_plugin_name(&post_spec.output_path, None, post_spec.explicit_id.as_deref());
        atomic_write_wasm_signature(&post_spec.output_path, &sign_wasm_artifact(&key, &bytes, plugin_name, None).map_err(bmsg)?)?;
        true
      } else {
        false
      };
      Ok((bytes.len(), signed))
    })
    .await
    .map_err(|e| bmsg(format!("build finalization task failed: {e}")))??;
    Ok(PluginBuildSuccess { id: spec.id.clone(), output_path: spec.output_path.clone(), bytes: byte_len, duration_ms: start.elapsed().as_millis() as u64, signed })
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
          let Ok(_p) = sem.acquire_owned().await else {
            return PluginBuildOutcome::Failed { id: spec.id, error: bmsg("build semaphore closed") };
          };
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
  type WatchHandle = (Arc<cordis_fs::Watcher>, Box<dyn FnOnce() + Send>);
  struct WatchHandles(Vec<WatchHandle>);
  impl Drop for WatchHandles {
    fn drop(&mut self) {
      for (w, unsub) in self.0.drain(..) {
        unsub();
        w.dispose();
      }
    }
  }
  fn bmsg(m: impl fmt::Display) -> BuildError {
    BuildError::Message(m.to_string())
  }
  fn bctx(ctx: &str, e: impl fmt::Display) -> BuildError {
    BuildError::Message(format!("{ctx}: {e}"))
  }
  fn prepare_builds(
    path: &str, opts: &BuildRunOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)],
  ) -> Result<(Vec<ResolvedPluginBuild>, Option<Arc<MlDsa65SecretKey>>)> {
    let p = Path::new(path);
    let resolved = resolve_config_sync(p, env, env_prefix, config_overrides).map_err(bmsg)?;
    let specs = resolve_plugin_builds(parent_dir_or_dot(p), &extract_plugin_builds(&resolved.value)?, opts)?;
    let key = opts
      .sign_key
      .as_deref()
      .map(|k| {
        let kp = Path::new(k);
        validate_secret_key_permissions(kp)?;
        load_secret_key(kp).map(Arc::new)
      })
      .transpose()
      .map_err(bmsg)?;
    Ok((specs, key))
  }
  #[cfg(feature = "hmr")]
  pub fn sync_hmr_wasm_plugins(hmr: &WasmHmr, plugins: &crate::runtime::include::WasmPluginTable) {
    for p in plugins.all() {
      if hmr.get_component(&p.path).is_none() {
        let _ = hmr.register_with_reload_context(&p.path, p.component, (*p.manifest).clone(), Some(p.observer), p.reload_context);
      }
    }
  }

  #[cfg(feature = "hmr")]
  async fn sync_hmr_wasm_plugins_async(hmr: &WasmHmr, plugins: &crate::runtime::include::WasmPluginTable) {
    let (hmr, plugins) = (hmr.clone(), plugins.clone());
    let _ = tokio::task::spawn_blocking(move || sync_hmr_wasm_plugins(&hmr, &plugins)).await;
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
  fn log_hmr_reload_events(events: &[ReloadEvent], output: CliOutputOptions) {
    let (c_out, c_err) = (output.color.should_color_stdout(), output.color.should_color_stderr());
    for (is_err, line) in events.iter().filter_map(format_hmr_reload_event) {
      if is_err {
        if c_err { eprintln!("\x1b[1;31m{line}\x1b[0m") } else { eprintln!("{line}") }
      } else if !output.quiet {
        if c_out { println!("\x1b[32m{line}\x1b[0m") } else { println!("{line}") }
      }
    }
  }

  #[doc(hidden)]
  pub fn format_build_summary_lines(sum: &BuildSummary, quiet: bool, color_stdout: bool, color_stderr: bool) -> (Vec<String>, Vec<String>) {
    let (mut stdout_lines, mut stderr_lines) = (Vec::new(), Vec::new());
    for o in &sum.outcomes {
      match o {
        PluginBuildOutcome::Success(s) if !quiet => {
          let label = if color_stdout { "\x1b[32mBuilt\x1b[0m" } else { "Built" };
          stdout_lines.push(format!("{label} {} -> {} ({} bytes, {}ms{})", s.id, s.output_path.display(), s.bytes, s.duration_ms, if s.signed { ", signed" } else { "" }));
        }
        PluginBuildOutcome::Success(_) => {}
        PluginBuildOutcome::Failed { id, error } => {
          let label = if color_stderr { format!("\x1b[1;31mFailed to build {id}:\x1b[0m") } else { format!("Failed to build {id}:") };
          stderr_lines.push(format!("{label} {error}"));
        }
      }
    }
    (stdout_lines, stderr_lines)
  }

  fn print_build_summary_with_output(sum: &BuildSummary, output: CliOutputOptions) {
    let (stdout_lines, stderr_lines) = format_build_summary_lines(sum, output.quiet, output.color.should_color_stdout(), output.color.should_color_stderr());
    for line in stdout_lines {
      println!("{line}");
    }
    for line in stderr_lines {
      eprintln!("{line}");
    }
  }

  fn format_build_summary_json(sum: &BuildSummary) -> Result<String> {
    #[derive(serde::Serialize)]
    #[serde(tag = "status", rename_all = "lowercase")]
    enum Outcome<'a> {
      Success { id: &'a str, output_path: std::borrow::Cow<'a, str>, bytes: usize, duration_ms: u64, signed: bool },
      Failed { id: &'a str, error: String },
    }
    #[derive(serde::Serialize)]
    struct Summary<'a> {
      ok: bool,
      outcomes: Vec<Outcome<'a>>,
    }
    let outcomes = sum
      .outcomes
      .iter()
      .map(|o| match o {
        PluginBuildOutcome::Success(s) => Outcome::Success { id: &s.id, output_path: s.output_path.to_string_lossy(), bytes: s.bytes, duration_ms: s.duration_ms, signed: s.signed },
        PluginBuildOutcome::Failed { id, error } => Outcome::Failed { id, error: error.to_string() },
      })
      .collect();
    serde_json::to_string_pretty(&Summary { ok: sum.all_succeeded(), outcomes }).map_err(bmsg)
  }

  fn select_plugin_ids<'a>(specs: &[ResolvedPluginBuild], plugins: &'a [String], config_path: &str) -> Result<HashSet<&'a str>> {
    let available: HashSet<&str> = specs.iter().map(|s| s.id.as_str()).collect();
    let mut selected = HashSet::with_capacity(plugins.len());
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
    Ok(selected)
  }

  async fn load_env_async(path: &str, env_opts: &crate::runtime::config::EnvLoadOptions, env_map: &BTreeMap<String, String>) -> Result<CliEnvResult> {
    let (path, env_opts, env_map) = (path.to_owned(), env_opts.clone(), env_map.clone());
    tokio::task::spawn_blocking(move || load_cli_env_for_config_with_process_env(&path, &env_opts, &env_map))
      .await
      .map_err(|e| bctx("env load task failed", e))?
      .map_err(|e| bctx("failed to load .env files", e))
  }

  pub async fn run_build(opts: &BuildOptions, env_map: &BTreeMap<String, String>) -> Result<i32> {
    let env = load_env_async(&opts.path, &opts.env, env_map).await?;
    run_build_with_cli_env_and_output(opts, &env, opts.env.env_prefix.as_deref(), &opts.config_overrides, CliOutputOptions::default()).await
  }

  pub async fn run_build_with_cli_env_and_output(opts: &BuildOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)], output: CliOutputOptions) -> Result<i32> {
    if opts.watch {
      let mut signals = crate::runtime::worker::supervisor::ShutdownSignals::new().map_err(|e| bctx("register shutdown signals", e))?;
      run_build_with_shutdown_and_cli_env_and_output(opts, env, env_prefix, config_overrides, output, async move {
        let _ = signals.recv().await;
      })
      .await
    } else {
      run_build_with_shutdown_and_cli_env_and_output(opts, env, env_prefix, config_overrides, output, std::future::ready(())).await
    }
  }

  async fn prepare_builds_async(
    path: &str, build_opts: &BuildRunOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)],
  ) -> Result<(Vec<ResolvedPluginBuild>, Option<Arc<MlDsa65SecretKey>>)> {
    let (path, build_opts, env_owned, prefix_owned, overrides_owned) = (path.to_owned(), build_opts.clone(), env.clone(), env_prefix.map(str::to_owned), config_overrides.to_vec());
    tokio::task::spawn_blocking(move || prepare_builds(&path, &build_opts, &env_owned, prefix_owned.as_deref(), &overrides_owned)).await.map_err(|e| bctx("prepare builds task failed", e))?
  }

  pub async fn run_build_with_shutdown_and_cli_env_and_output(
    opts: &BuildOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)], output: CliOutputOptions, shutdown: impl std::future::Future<Output = ()>,
  ) -> Result<i32> {
    let (mut specs, key) = prepare_builds_async(&opts.path, &opts.build, env, env_prefix, config_overrides).await?;
    if !opts.plugins.is_empty() {
      let selected = select_plugin_ids(&specs, &opts.plugins, &opts.path)?;
      specs.retain(|s| selected.contains(s.id.as_str()));
    }
    if specs.is_empty() {
      if opts.json {
        println!("{}", format_build_summary_json(&BuildSummary::default())?);
      } else if !output.quiet {
        println!("No plugin builds configured in {}", opts.path);
      }
      return Ok(0);
    }
    let emit = |sum: &BuildSummary| -> Result<()> {
      if opts.json {
        println!("{}", format_build_summary_json(sum)?);
      } else {
        print_build_summary_with_output(sum, output);
      }
      Ok(())
    };
    let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key.clone(), Some(env.loaded.env.as_map())).await;
    emit(&sum)?;
    if !opts.watch {
      return Ok(i32::from(!sum.all_succeeded()));
    }
    let win = Duration::from_millis(crate::runtime::config::DEFAULT_DEV_DEBOUNCE_MS.max(10));
    let mut wctx = start_watch_context(&specs, &opts.path, crate::runtime::config::DEFAULT_DEV_DEBOUNCE_MS).await?;
    let mut deb = WatchDebouncer::with_limits(win, win.saturating_mul(4), specs.len().max(1));
    tokio::pin!(shutdown);
    loop {
      let batch = tokio::select! {
        () = &mut shutdown => break,
        b = next_debounced_batch(&mut wctx.rx, &wctx.overflow, &mut deb) => match b { Some(b) => b, None => break }
      };
      let overflowed = batch.overflowed || wctx.overflow.swap(false, Ordering::AcqRel);
      let mut dirty: Vec<ResolvedPluginBuild> = Vec::new();
      if let Some(changed) = reload_and_rewatch_specs(
        &batch.items,
        overflowed,
        &opts.path,
        &opts.build,
        &opts.env,
        env.loaded.env.as_map(),
        config_overrides,
        &opts.plugins,
        &wctx.fs,
        wctx.fs_debounce_ms,
        &wctx.tx,
        &wctx.overflow,
        &mut specs,
        &mut wctx.plugin_ws,
        "cordis build --watch",
      )
      .await
      {
        dirty.extend(changed);
      }
      collect_dirty_specs(&specs, &batch.items, overflowed, &mut dirty);
      if !dirty.is_empty() {
        let rsum = build_all_plugins_with_signing_and_env(&dirty, opts.build.jobs, key.clone(), Some(env.loaded.env.as_map())).await;
        emit(&rsum)?;
      }
    }
    drop(wctx);
    Ok(0)
  }

  pub async fn run_dev_with_cli_env_and_output(opts: DevOptions, env: &CliEnvResult, output: CliOutputOptions) -> Result<i32> {
    let mut signals = crate::runtime::worker::supervisor::ShutdownSignals::new().map_err(|e| bctx("register shutdown signals", e))?;
    run_dev_with_shutdown_and_cli_env_and_output(opts, env, output, async move {
      let _ = signals.recv().await;
    })
    .await
  }

  pub async fn run_dev_with_shutdown(opts: DevOptions, env_map: &BTreeMap<String, String>, shutdown: impl std::future::Future<Output = ()>) -> Result<i32> {
    let env = load_env_async(&opts.config.path, &opts.env, env_map).await?;
    run_dev_with_shutdown_and_cli_env(opts, &env, shutdown).await
  }

  fn check_unselected_signed(specs: &[ResolvedPluginBuild], selected: &HashSet<&str>, cfg: &crate::runtime::config::WorkerConfig) -> Result<()> {
    let unselected: Vec<_> = specs.iter().filter(|s| !selected.contains(s.id.as_str()) && s.output_path.is_file()).collect();
    if unselected.is_empty() {
      return Ok(());
    }
    let base_dir = cfg.base_url.as_ref().map_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), PathBuf::from);
    let store = (!cfg.trust_keys.is_empty()).then(|| load_trust_store_from_paths(&cfg.trust_keys, Some(&base_dir)).map_err(bmsg)).transpose()?;
    let unsigned: Vec<&str> = unselected
      .iter()
      .filter(|u| {
        !store.as_ref().is_some_and(|st| {
          let wb = crate::cli::env::io::read_bounded_bytes(&u.output_path, crate::cli::env::io::MAX_WASM_FILE_BYTES).ok();
          let sb = crate::cli::env::io::read_bounded_bytes(&wasm_signature_sidecar_path(&u.output_path), crate::cli::env::io::MAX_SIGNATURE_FILE_BYTES).ok();
          wb.zip(sb).and_then(|(w, s)| decode_wasm_envelope(&s).ok().and_then(|e| verify_wasm_envelope(st, &w, &e, None, None).ok())).is_some()
        })
      })
      .map(|u| u.id.as_str())
      .collect();
    if unsigned.is_empty() {
      Ok(())
    } else {
      Err(bmsg(format!(
        "unselected plugin(s) [{}] are excluded by `--plugin` and lack a valid ML-DSA-65 signature under configured `--trust-key`s; \
         remove `--plugin`, sign them with `cordis sign-wasm` and pass `--trust-key`, or pass `--allow-unsigned-wasm`",
        unsigned.join(", ")
      )))
    }
  }

  #[doc(hidden)]
  #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
  pub enum DevWatchEvent {
    Plugin(String),
    ConfigReload,
    RebuildAll,
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum DevShortcut {
    Help,
    Rebuild,
    ShowUrls,
    OpenBrowser,
    ClearScreen,
    Quit,
  }

  pub fn should_enable_dev_shortcuts(stdin_is_tty: bool, quiet: bool) -> bool {
    stdin_is_tty && !quiet
  }

  pub fn parse_dev_shortcut(line: &str) -> Option<DevShortcut> {
    let [b] = line.trim().as_bytes() else { return None };
    match b.to_ascii_lowercase() {
      b'h' | b'?' => Some(DevShortcut::Help),
      b'r' => Some(DevShortcut::Rebuild),
      b'u' => Some(DevShortcut::ShowUrls),
      b'o' => Some(DevShortcut::OpenBrowser),
      b'c' => Some(DevShortcut::ClearScreen),
      b'q' => Some(DevShortcut::Quit),
      _ => None,
    }
  }

  pub fn format_dev_shortcut_help() -> &'static str {
    "Shortcuts (press key + Enter):\n  h  show shortcut help\n  r  trigger full rebuild and HMR reload\n  u  show active server and HMR URLs\n  o  open in browser\n  c  clear screen\n  q  quit"
  }

  pub fn format_dev_urls(server_url: Option<&str>, hmr_url: Option<&str>) -> String {
    format!("Server: {}\nHMR:    {}", server_url.unwrap_or("not running"), hmr_url.unwrap_or("disabled"))
  }

  pub fn browser_open_command(url: &str) -> (&'static str, Vec<String>) {
    #[cfg(target_os = "macos")]
    return ("open", vec![url.to_owned()]);
    #[cfg(target_os = "windows")]
    return ("cmd", vec!["/C".into(), "start".into(), String::new(), url.to_owned()]);
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    ("xdg-open", vec![url.to_owned()])
  }

  fn active_dev_server_url(rt: &NativeRuntime) -> Option<String> {
    #[cfg(feature = "server")]
    {
      let srv = rt.ctx().get_named::<cordis_server::Server>("std:server")?;
      let (mut host, mut scheme) = ("127.0.0.1".to_owned(), "http");
      for decl in rt.include().effective_tree() {
        if decl.spec_name() == Some("@cordisjs/server")
          && let Some(cfg) = decl.get("config")
        {
          if let Some(h) = cfg.get("host").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
            host = h.to_owned();
          }
          if cfg.get("tls").is_some_and(|v| !matches!(v, crate::runtime::include::ConfigValue::Null)) {
            scheme = "https";
          }
          break;
        }
      }
      let display_host = match host.as_str() {
        "0.0.0.0" => "127.0.0.1".to_owned(),
        "::" | "[::]" => "[::1]".to_owned(),
        h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
        h => h.to_owned(),
      };
      Some(format!("{scheme}://{display_host}:{}", srv.port()))
    }
    #[cfg(not(feature = "server"))]
    {
      let _ = rt;
      None
    }
  }

  fn spawn_tty_shortcut_reader() -> mpsc::Receiver<DevShortcut> {
    let (tx, rx) = mpsc::channel(16);
    let _ = std::thread::Builder::new().name("cordis-dev-tty".into()).spawn(move || {
      use std::io::BufRead;
      let stdin = std::io::stdin();
      let mut locked = stdin.lock();
      let mut line = String::new();
      while let Ok(n) = locked.read_line(&mut line) {
        if n == 0 {
          break;
        }
        if let Some(sc) = parse_dev_shortcut(&line)
          && tx.blocking_send(sc).is_err()
        {
          break;
        }
        line.clear();
      }
    });
    rx
  }

  struct DevWatchContext {
    fs: Fs,
    _fs_mount: cordis_fs::MountGuard,
    tx: mpsc::Sender<DevWatchEvent>,
    rx: mpsc::Receiver<DevWatchEvent>,
    overflow: Arc<AtomicBool>,
    fs_debounce_ms: u64,
    plugin_ws: WatchHandles,
    config_ws: WatchHandles,
  }

  async fn start_watch_context(specs: &[ResolvedPluginBuild], config_path: &str, debounce_ms: u64) -> Result<DevWatchContext> {
    let fs = Fs::new();
    let _fs_mount = fs.mount("file:", Arc::new(LocalFs::new())).map_err(bmsg)?;
    let (tx, rx) = mpsc::channel::<DevWatchEvent>(specs.len().saturating_mul(4).clamp(64, 1024));
    let overflow = Arc::new(AtomicBool::new(false));
    let fs_debounce_ms = (debounce_ms / 4).clamp(10, 40);
    let plugin_ws = spawn_plugin_watchers(&fs, specs, fs_debounce_ms, &tx, &overflow).await?;
    let config_ws = spawn_config_watcher(&fs, config_path, fs_debounce_ms, &tx, &overflow).await;
    Ok(DevWatchContext { fs, _fs_mount, tx, rx, overflow, fs_debounce_ms, plugin_ws, config_ws })
  }

  fn collect_dirty_specs(specs: &[ResolvedPluginBuild], items: &[DevWatchEvent], overflowed: bool, dirty: &mut Vec<ResolvedPluginBuild>) {
    let mut seen: HashSet<String> = dirty.iter().map(|d| d.id.clone()).collect();
    let mut push_unique = |sp: &ResolvedPluginBuild| {
      if seen.insert(sp.id.clone()) {
        dirty.push(sp.clone());
      }
    };
    if overflowed || items.contains(&DevWatchEvent::RebuildAll) {
      specs.iter().for_each(&mut push_unique);
    } else {
      let by_id: HashMap<&str, &ResolvedPluginBuild> = specs.iter().map(|sp| (sp.id.as_str(), sp)).collect();
      for ev in items {
        if let DevWatchEvent::Plugin(id) = ev
          && let Some(&sp) = by_id.get(id.as_str())
        {
          push_unique(sp);
        }
      }
    }
  }

  fn plugin_build_eq(a: &ResolvedPluginBuild, b: &ResolvedPluginBuild) -> bool {
    (&a.id, &a.source_dir, a.toolchain, &a.sign_key_path, &a.watch_ignore, &a.ignore_dirs, &a.watch_extensions, &a.output_path, &a.artifact_path, &a.command_steps, &a.target, a.release)
      == (&b.id, &b.source_dir, b.toolchain, &b.sign_key_path, &b.watch_ignore, &b.ignore_dirs, &b.watch_extensions, &b.output_path, &b.artifact_path, &b.command_steps, &b.target, b.release)
  }

  #[doc(hidden)]
  pub fn diff_plugin_specs(prev: &[ResolvedPluginBuild], next: &[ResolvedPluginBuild]) -> (bool, Vec<ResolvedPluginBuild>) {
    let mut prev_by_id: HashMap<&str, Vec<&ResolvedPluginBuild>> = HashMap::with_capacity(prev.len());
    for ps in prev {
      prev_by_id.entry(ps.id.as_str()).or_default().push(ps);
    }
    let changed: Vec<ResolvedPluginBuild> = next.iter().filter(|ns| !prev_by_id.get(ns.id.as_str()).is_some_and(|group| group.iter().any(|ps| plugin_build_eq(ps, ns)))).cloned().collect();
    (prev.len() != next.len() || !changed.is_empty(), changed)
  }

  #[doc(hidden)]
  #[allow(clippy::too_many_arguments)]
  pub async fn reload_dev_specs_on_watch_batch(
    batch_items: &[DevWatchEvent], overflowed: bool, config_path: &str, build_opts: &BuildRunOptions, env_opts: &crate::runtime::config::EnvLoadOptions, env_map: &BTreeMap<String, String>,
    config_overrides: &[(String, String)], plugins_filter: &[String],
  ) -> Option<Result<Vec<ResolvedPluginBuild>>> {
    if !overflowed && !batch_items.contains(&DevWatchEvent::ConfigReload) {
      return None;
    }
    let (cp, bo, eo, em, ov, pl) = (config_path.to_owned(), build_opts.clone(), env_opts.clone(), env_map.clone(), config_overrides.to_vec(), plugins_filter.to_vec());
    Some(tokio::task::spawn_blocking(move || reload_dev_specs(&cp, &bo, &eo, &em, &ov, &pl)).await.map_err(|e| bctx("reload dev specs task failed", e)).and_then(|r| r))
  }

  pub fn format_dev_readiness_banner(mode: &str, config_path: &str, hmr_status: &str, watched_plugins: usize) -> String {
    format!("cordis dev ready (mode={mode}, config={config_path}, hmr={hmr_status}, watched_plugins={watched_plugins})")
  }

  fn format_dev_readiness_banner_with_color(mode: &str, config_path: &str, hmr_status: &str, watched_plugins: usize, use_color: bool) -> String {
    if use_color {
      format!("\x1b[32mcordis dev ready\x1b[0m (mode={mode}, config={config_path}, hmr={hmr_status}, watched_plugins={watched_plugins})")
    } else {
      format_dev_readiness_banner(mode, config_path, hmr_status, watched_plugins)
    }
  }

  async fn push_dir_watcher(ws: &mut WatchHandles, fs: &Fs, dir: &Path, fs_debounce_ms: u64, filter: WatchFilter, sink: (&mpsc::Sender<DevWatchEvent>, &Arc<AtomicBool>), event: DevWatchEvent) {
    if let Ok(url) = Url::from_directory_path(dir)
      && let Ok(w) = fs.watch_async_with(url, WatchOptions { debounce_ms: Some(fs_debounce_ms), filter: Some(filter) }).await
    {
      let (tx_i, ov_i) = (sink.0.clone(), Arc::clone(sink.1));
      let unsub = w.on_change(move |_| {
        if let Err(mpsc::error::TrySendError::Full(_)) = tx_i.try_send(event.clone()) {
          ov_i.store(true, Ordering::Release);
        }
      });
      ws.0.push((w, unsub));
    }
  }

  async fn spawn_plugin_watchers(fs: &Fs, specs: &[ResolvedPluginBuild], fs_debounce_ms: u64, tx: &mpsc::Sender<DevWatchEvent>, overflow: &Arc<AtomicBool>) -> Result<WatchHandles> {
    let dirs: Vec<PathBuf> = specs.iter().map(|sp| sp.source_dir.clone()).collect();
    let canonicals =
      tokio::task::spawn_blocking(move || dirs.into_iter().map(|d| std::fs::canonicalize(&d).ok()).collect::<Vec<_>>()).await.map_err(|e| bctx("canonicalize plugin watch dirs task failed", e))?;
    let mut ws = WatchHandles(Vec::new());
    for (sp, canon) in specs.iter().zip(canonicals) {
      if let Some(canon) = canon {
        let filter = try_source_watch_filter(sp.toolchain, sp.watch_extensions.clone(), sp.ignore_dirs.iter().cloned().collect(), &sp.watch_ignore)?;
        push_dir_watcher(&mut ws, fs, &canon, fs_debounce_ms, filter, (tx, overflow), DevWatchEvent::Plugin(sp.id.clone())).await;
      }
    }
    Ok(ws)
  }

  fn is_matching_config_file(rel: &str, file_name: &str, stem: &str) -> bool {
    let base = rel.rsplit(['/', '\\']).next().unwrap_or(rel);
    if base == file_name {
      return true;
    }
    !stem.is_empty() && base.strip_prefix(stem).is_some_and(|rest| rest.starts_with('.') && (rest.ends_with(".yml") || rest.ends_with(".yaml") || rest.ends_with(".json")))
  }

  async fn spawn_config_watcher(fs: &Fs, config_path: &str, fs_debounce_ms: u64, tx: &mpsc::Sender<DevWatchEvent>, overflow: &Arc<AtomicBool>) -> WatchHandles {
    let mut ws = WatchHandles(Vec::new());
    let cfg = Path::new(config_path);
    let file_name = cfg.file_name().and_then(|s| s.to_str()).unwrap_or("cordis.yml").to_owned();
    let stem = cfg.file_stem().and_then(|s| s.to_str()).unwrap_or("cordis").to_owned();
    let parent = parent_dir_or_dot(cfg).to_path_buf();
    if let Some(canon_dir) = tokio::task::spawn_blocking(move || std::fs::canonicalize(&parent).ok()).await.ok().flatten() {
      let filter = WatchFilter::Predicate(Arc::new(move |rel: &str, is_dir: bool| !is_dir && is_matching_config_file(rel, &file_name, &stem)));
      push_dir_watcher(&mut ws, fs, &canon_dir, fs_debounce_ms, filter, (tx, overflow), DevWatchEvent::ConfigReload).await;
    }
    ws
  }

  fn reload_dev_specs(
    config_path: &str, build_opts: &BuildRunOptions, env_opts: &crate::runtime::config::EnvLoadOptions, env_map: &BTreeMap<String, String>, config_overrides: &[(String, String)],
    plugins_filter: &[String],
  ) -> Result<Vec<ResolvedPluginBuild>> {
    let env_res = load_cli_env_for_config_with_process_env(config_path, env_opts, env_map).map_err(|e| bctx("failed to load .env files", e))?;
    let (mut specs, _) = prepare_builds(config_path, build_opts, &env_res, env_opts.env_prefix.as_deref(), config_overrides)?;
    if !plugins_filter.is_empty() {
      let selected = select_plugin_ids(&specs, plugins_filter, config_path)?;
      specs.retain(|s| selected.contains(s.id.as_str()));
    }
    Ok(specs)
  }

  #[allow(clippy::too_many_arguments)]
  async fn reload_and_rewatch_specs(
    batch_items: &[DevWatchEvent], overflowed: bool, config_path: &str, build_opts: &BuildRunOptions, env_opts: &crate::runtime::config::EnvLoadOptions, env_map: &BTreeMap<String, String>,
    config_overrides: &[(String, String)], plugins_filter: &[String], fs: &Fs, fs_debounce_ms: u64, tx: &mpsc::Sender<DevWatchEvent>, overflow: &Arc<AtomicBool>, specs: &mut Vec<ResolvedPluginBuild>,
    plugin_ws: &mut WatchHandles, log_prefix: &str,
  ) -> Option<Vec<ResolvedPluginBuild>> {
    match reload_dev_specs_on_watch_batch(batch_items, overflowed, config_path, build_opts, env_opts, env_map, config_overrides, plugins_filter).await? {
      Ok(new_specs) => {
        let (changed_any, changed) = diff_plugin_specs(specs, &new_specs);
        if !changed_any {
          return None;
        }
        match spawn_plugin_watchers(fs, &new_specs, fs_debounce_ms, tx, overflow).await {
          Ok(new_ws) => {
            (*specs, *plugin_ws) = (new_specs, new_ws);
            Some(changed)
          }
          Err(e) => {
            eprintln!("{log_prefix}: failed to update plugin watchers after config reload: {e}");
            None
          }
        }
      }
      Err(e) => {
        eprintln!("{log_prefix}: failed to reload build specs from {config_path}: {e}");
        None
      }
    }
  }

  pub async fn run_dev_with_shutdown_and_cli_env(opts: DevOptions, env: &CliEnvResult, shutdown: impl std::future::Future<Output = ()>) -> Result<i32> {
    run_dev_with_shutdown_and_cli_env_and_output(opts, env, CliOutputOptions::default(), shutdown).await
  }

  #[doc(hidden)]
  pub async fn run_dev_with_shutdown_and_cli_env_and_output(opts: DevOptions, env: &CliEnvResult, output: CliOutputOptions, shutdown: impl std::future::Future<Output = ()>) -> Result<i32> {
    run_dev_with_ready_and_shutdown_and_cli_env_and_output(opts, env, output, None, shutdown).await
  }

  #[doc(hidden)]
  pub async fn run_dev_with_ready_and_shutdown_and_cli_env_and_output(
    opts: DevOptions, env: &CliEnvResult, output: CliOutputOptions, ready: Option<tokio::sync::oneshot::Sender<()>>, shutdown: impl std::future::Future<Output = ()>,
  ) -> Result<i32> {
    let shortcut_rx = should_enable_dev_shortcuts(std::io::IsTerminal::is_terminal(&std::io::stdin()), output.quiet).then(spawn_tty_shortcut_reader);
    run_dev_inner(opts, env, output, shutdown, shortcut_rx, ready).await
  }

  #[doc(hidden)]
  pub async fn run_dev_with_shortcuts_and_output(
    opts: DevOptions, env: &CliEnvResult, output: CliOutputOptions, shutdown: impl std::future::Future<Output = ()>, shortcut_rx: Option<mpsc::Receiver<DevShortcut>>,
  ) -> Result<i32> {
    run_dev_inner(opts, env, output, shutdown, shortcut_rx, None).await
  }

  async fn run_dev_inner(
    mut opts: DevOptions, env: &CliEnvResult, output: CliOutputOptions, shutdown: impl std::future::Future<Output = ()>, shortcut_rx: Option<mpsc::Receiver<DevShortcut>>,
    ready: Option<tokio::sync::oneshot::Sender<()>>,
  ) -> Result<i32> {
    #[cfg(not(feature = "hmr"))]
    if opts.hmr_port_explicit {
      return Err(bmsg(format!("`--hmr-port {}` requires the `hmr` feature, which is not enabled in this build; rebuild with `--features hmr` or `--features full-services`", opts.hmr_port)));
    }
    if output.quiet && opts.config.log_level.is_none() {
      opts.config.log_level = Some("error".to_owned());
    }
    opts.config.mode = opts.config.mode.or_else(|| Some(env.mode.clone()));
    let (mut specs, mut key) = prepare_builds_async(&opts.config.path, &opts.build, env, opts.config.env.env_prefix.as_deref(), &opts.config.config_overrides).await?;
    if !opts.plugins.is_empty() {
      let selected = select_plugin_ids(&specs, &opts.plugins, &opts.config.path)?;
      if !opts.config.allow_unsigned_wasm {
        let specs_check = specs.clone();
        let selected_owned: HashSet<String> = selected.iter().map(|s| (*s).to_owned()).collect();
        let cfg_check = opts.config.clone();
        tokio::task::spawn_blocking(move || {
          let sel_ref: HashSet<&str> = selected_owned.iter().map(String::as_str).collect();
          check_unselected_signed(&specs_check, &sel_ref, &cfg_check)
        })
        .await
        .map_err(|e| bctx("verify unselected plugin signatures task failed", e))??;
      }
      specs.retain(|s| selected.contains(s.id.as_str()));
    }
    let mut extra_trust_keys = Vec::new();
    if key.is_none() && !opts.config.allow_unsigned_wasm {
      let kp = tokio::task::spawn_blocking(MlDsa65Keypair::generate)
        .await
        .map_err(|e| bctx("generate ephemeral dev signing key task failed", e))?
        .map_err(|e| bctx("generate ephemeral dev signing key", e))?;
      extra_trust_keys.push(kp.public_key().clone());
      key = Some(Arc::new(kp.secret_key().clone()));
    }
    let (env_map, win) = (env.loaded.env.as_map(), Duration::from_millis(opts.debounce_ms.max(10)));
    let max_wait = win.saturating_mul(4);
    let DevWatchContext { fs, _fs_mount, tx, mut rx, overflow, fs_debounce_ms, mut plugin_ws, config_ws } = start_watch_context(&specs, &opts.config.path, opts.debounce_ms).await?;
    tokio::pin!(shutdown);
    if !opts.skip_build && !specs.is_empty() {
      let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key.clone(), Some(env_map)).await;
      print_build_summary_with_output(&sum, output);
      if !sum.all_succeeded() {
        let mut failed: HashSet<String> = sum.outcomes.iter().zip(specs.iter()).filter(|&(o, _)| matches!(o, PluginBuildOutcome::Failed { .. })).map(|(_, sp)| sp.id.clone()).collect();
        eprintln!("cordis dev: initial build failed; watching for source changes before booting runtime...");
        let mut deb = WatchDebouncer::with_limits(win, max_wait, specs.len().max(1));
        while !failed.is_empty() {
          let batch = tokio::select! {
            () = &mut shutdown => return Ok(1),
            b = next_debounced_batch(&mut rx, &overflow, &mut deb) => match b { Some(b) => b, None => return Ok(1) }
          };
          let overflowed = batch.overflowed || overflow.swap(false, Ordering::AcqRel);
          let mut reloaded_cfg = false;
          if reload_and_rewatch_specs(
            &batch.items, overflowed, &opts.config.path, &opts.build, &opts.config.env, env_map, &opts.config.config_overrides, &opts.plugins, &fs, fs_debounce_ms, &tx, &overflow, &mut specs,
            &mut plugin_ws, "cordis dev",
          )
          .await
          .is_some()
          {
            failed = specs.iter().map(|sp| sp.id.clone()).collect();
            reloaded_cfg = true;
            if specs.is_empty() {
              break;
            }
          }
          let rebuild: Vec<ResolvedPluginBuild> = if reloaded_cfg || overflowed {
            specs.clone()
          } else {
            let mut wanted: HashSet<String> = failed.clone();
            for ev in batch.items {
              if let DevWatchEvent::Plugin(id) = ev {
                wanted.insert(id);
              }
            }
            specs.iter().filter(|sp| wanted.contains(&sp.id)).cloned().collect()
          };
          if rebuild.is_empty() {
            continue;
          }
          let rsum = build_all_plugins_with_signing_and_env(&rebuild, opts.build.jobs, key.clone(), Some(env_map)).await;
          print_build_summary_with_output(&rsum, output);
          for (sp, o) in rebuild.iter().zip(rsum.outcomes.iter()) {
            if matches!(o, PluginBuildOutcome::Success(_)) {
              failed.remove(&sp.id);
            } else {
              failed.insert(sp.id.clone());
            }
          }
        }
      }
    }
    let svc = build_logger(&opts.config).map_err(bmsg)?;
    let rt = NativeRuntime::boot_with_preloaded_env_and_trust_keys(&opts.config, &svc.logger("cordis"), None, Some(env), &extra_trust_keys).await.map_err(bmsg)?;
    #[cfg(feature = "hmr")]
    let hmr = if !opts.no_hmr {
      let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), HmrConfig { debounce: win, max_wait, ..Default::default() });
      #[cfg(feature = "template")]
      hmr.bind_template_registry(rt.template_services());
      sync_hmr_wasm_plugins_async(&hmr, &rt.include().wasm_plugins()).await;
      Some(hmr)
    } else {
      None
    };
    #[cfg(feature = "hmr")]
    let hmr_server = if let Some(ref hmr) = hmr {
      let raw_dirs: Vec<PathBuf> = std::iter::once(parent_dir_or_dot(Path::new(&opts.config.path)).to_path_buf())
        .chain(rt.include().wasm_plugins().all().into_iter().filter_map(|p| non_empty_parent(&p.path).map(Path::to_path_buf)))
        .collect();
      let mut candidates: Vec<PathBuf> = tokio::task::spawn_blocking(move || raw_dirs.into_iter().filter_map(|d| std::fs::canonicalize(&d).ok()).collect()).await.unwrap_or_default();
      candidates.sort_by(|a, b| a.components().count().cmp(&b.components().count()).then_with(|| a.cmp(b)));
      let mut watched = HashSet::with_capacity(candidates.len());
      for dir in candidates {
        if !dir.ancestors().any(|a| watched.contains(a))
          && let Ok(url) = Url::from_directory_path(&dir)
          && let Ok(watcher) = hmr.watch_dir_async(&fs, url).await
        {
          #[cfg(feature = "template")]
          let _ = hmr.attach_child_template_watchers(&watcher, rt.include().children().into_iter().map(|(_, f)| f));
          #[cfg(not(feature = "template"))]
          let _ = watcher;
          watched.insert(dir);
        }
      }
      let srv = match match HmrHttpControl::try_new(hmr.clone()).map_err(bmsg) {
        Ok(ctrl) => HmrServerHandle::start(opts.hmr_port, ctrl).await.map_err(bmsg),
        Err(e) => Err(e),
      } {
        Ok(srv) => srv,
        Err(e) => {
          hmr.dispose();
          rt.shutdown().await;
          return Err(e);
        }
      };
      if !output.quiet {
        println!("HMR server listening on http://{}", srv.addr());
      }
      Some(srv)
    } else {
      None
    };
    #[cfg(not(feature = "hmr"))]
    if !opts.no_hmr {
      eprintln!("cordis dev warning: HMR is unavailable in this build (missing `hmr` feature); rebuild with `--features hmr` or `--features full-services` to enable hot reload");
    }
    let hmr_url: Option<String> = {
      #[cfg(feature = "hmr")]
      {
        hmr_server.as_ref().map(|srv| format!("http://{}", srv.addr()))
      }
      #[cfg(not(feature = "hmr"))]
      {
        None
      }
    };
    let hmr_status = hmr_url.clone().unwrap_or_else(|| {
      #[cfg(feature = "hmr")]
      {
        "disabled".to_owned()
      }
      #[cfg(not(feature = "hmr"))]
      {
        if opts.no_hmr { "disabled".to_owned() } else { "unavailable".to_owned() }
      }
    });
    let active_mode = opts.config.mode.as_deref().unwrap_or(&env.mode);
    if !output.quiet {
      println!("{}", format_dev_readiness_banner_with_color(active_mode, &opts.config.path, &hmr_status, specs.len(), output.color.should_color_stdout()));
      if shortcut_rx.is_some() {
        println!("press h + enter to show help");
      }
    }
    let initial_len = specs.len().max(1);
    let bg_state = Arc::new(std::sync::Mutex::new((specs, plugin_ws)));
    let bg_state_main = Arc::clone(&bg_state);
    let (kc, jobs, live_env) = (key, opts.build.jobs, rt.live_env());
    let (cfg_path_bg, build_opts_bg, env_opts_bg, overrides_bg, plugins_bg) =
      (opts.config.path.clone(), opts.build.clone(), opts.config.env.clone(), opts.config.config_overrides.clone(), opts.plugins.clone());
    let (tx_shortcut, overflow_shortcut) = (tx.clone(), Arc::clone(&overflow));
    let (fs_bg, tx_bg, ov_bg) = (fs.clone(), tx, Arc::clone(&overflow));
    #[cfg(feature = "hmr")]
    let (hmr_bg, include_bg) = (hmr.clone(), rt.include().clone());
    #[cfg(not(feature = "hmr"))]
    let no_hmr_bg = opts.no_hmr;
    let task = tokio::spawn(async move {
      let deb = WatchDebouncer::with_limits(win, max_wait, initial_len);
      run_debounced_channel_loop(rx, overflow, deb, move |batch| {
        let (bg_state, kc, live_env) = (Arc::clone(&bg_state), kc.clone(), live_env.clone());
        let (cfg_path_bg, build_opts_bg, env_opts_bg, overrides_bg, plugins_bg) = (cfg_path_bg.clone(), build_opts_bg.clone(), env_opts_bg.clone(), overrides_bg.clone(), plugins_bg.clone());
        let (fs_bg, tx_bg, ov_bg) = (fs_bg.clone(), tx_bg.clone(), Arc::clone(&ov_bg));
        #[cfg(feature = "hmr")]
        let (hmr_bg, include_bg) = (hmr_bg.clone(), include_bg.clone());
        async move {
          let mut dirty: Vec<ResolvedPluginBuild> = Vec::new();
          let overflowed = batch.overflowed || ov_bg.swap(false, Ordering::AcqRel);
          if let Some(res) = reload_dev_specs_on_watch_batch(&batch.items, overflowed, &cfg_path_bg, &build_opts_bg, &env_opts_bg, live_env.snapshot().as_ref(), &overrides_bg, &plugins_bg).await {
            match res {
              Ok(new_specs) => {
                let (specs_changed, changed) = diff_plugin_specs(&bg_state.lock().unwrap_or_else(|e| e.into_inner()).0, &new_specs);
                if specs_changed {
                  match spawn_plugin_watchers(&fs_bg, &new_specs, fs_debounce_ms, &tx_bg, &ov_bg).await {
                    Ok(new_ws) => {
                      let mut guard = bg_state.lock().unwrap_or_else(|e| e.into_inner());
                      (guard.0, guard.1) = (new_specs, new_ws);
                      dirty.extend(changed);
                    }
                    Err(e) => eprintln!("cordis dev: failed to update plugin watchers after config reload: {e}"),
                  }
                }
              }
              Err(e) => eprintln!("cordis dev: failed to reload build specs from {cfg_path_bg}: {e}"),
            }
          }
          collect_dirty_specs(&bg_state.lock().unwrap_or_else(|e| e.into_inner()).0, &batch.items, overflowed, &mut dirty);
          if !dirty.is_empty() {
            let sum = build_all_plugins_with_signing_and_env(&dirty, jobs, kc, Some(live_env.snapshot().as_ref())).await;
            print_build_summary_with_output(&sum, output);
            #[cfg(feature = "hmr")]
            if let Some(ref hmr_bg) = hmr_bg {
              let mut rebuilt = Vec::new();
              for (o, sp) in sum.outcomes.iter().zip(dirty.iter()) {
                match o {
                  PluginBuildOutcome::Success(s) => rebuilt.push(s.output_path.to_string_lossy().into_owned()),
                  PluginBuildOutcome::Failed { id, error } => {
                    let out_path = sp.output_path.clone();
                    let path = tokio::task::spawn_blocking(move || std::fs::canonicalize(&out_path))
                      .await
                      .ok()
                      .and_then(std::result::Result::ok)
                      .map(|p| p.to_string_lossy().into_owned())
                      .unwrap_or_else(|| sp.output_path.to_string_lossy().into_owned());
                    let ev = hmr_bg.publish_event(ReloadEvent::Failed {
                      path: path.clone(),
                      error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: id.clone(), path, message: error.to_string(), fiber_ids: Vec::new() },
                    });
                    log_hmr_reload_events(std::slice::from_ref(&ev.event), output);
                  }
                }
              }
              if !rebuilt.is_empty() {
                sync_hmr_wasm_plugins_async(hmr_bg, &include_bg.wasm_plugins()).await;
                log_hmr_reload_events(&hmr_bg.reload_paths(&rebuilt).await, output);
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
    if let Some(tx) = ready {
      let _ = tx.send(());
    }
    if let Some(mut sc_rx) = shortcut_rx {
      loop {
        tokio::select! {
          () = &mut shutdown => break,
          ev = sc_rx.recv() => match ev {
            Some(DevShortcut::Help) => println!("{}", format_dev_shortcut_help()),
            Some(DevShortcut::ShowUrls) => println!("{}", format_dev_urls(active_dev_server_url(&rt).as_deref(), hmr_url.as_deref())),
            Some(DevShortcut::ClearScreen) => {
              let _ = std::io::Write::write_all(&mut std::io::stdout(), b"\x1b[2J\x1b[H");
              let _ = std::io::Write::flush(&mut std::io::stdout());
            }
            Some(DevShortcut::OpenBrowser) => {
              if let Some(url) = active_dev_server_url(&rt).or_else(|| hmr_url.clone()) {
                let (prog, args) = browser_open_command(&url);
                if let Err(e) = Command::new(prog).args(&args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
                  eprintln!("cordis dev: failed to open `{url}` with `{prog}`: {e}");
                }
              } else {
                println!("cordis dev: no active server or HMR URL to open");
              }
            }
            Some(DevShortcut::Rebuild) => {
              if !output.quiet {
                println!("cordis dev: triggering full rebuild and HMR reload...");
              }
              let has_specs = !bg_state_main.lock().unwrap_or_else(|e| e.into_inner()).0.is_empty();
              if has_specs {
                if let Err(mpsc::error::TrySendError::Full(_)) = tx_shortcut.try_send(DevWatchEvent::RebuildAll) {
                  overflow_shortcut.store(true, Ordering::Release);
                }
              } else {
                #[cfg(feature = "hmr")]
                if let Some(ref hmr) = hmr {
                  let paths: Vec<String> = rt.include().wasm_plugins().all().into_iter().map(|p| p.path.to_string_lossy().into_owned()).collect();
                  if !paths.is_empty() {
                    sync_hmr_wasm_plugins_async(hmr, &rt.include().wasm_plugins()).await;
                    log_hmr_reload_events(&hmr.reload_paths(&paths).await, output);
                  }
                }
              }
            }
            Some(DevShortcut::Quit) => break,
            None => {
              shutdown.await;
              break;
            }
          }
        }
      }
    } else {
      shutdown.await;
    }
    task.abort();
    drop(config_ws);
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

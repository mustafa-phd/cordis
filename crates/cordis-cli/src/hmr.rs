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
  use std::time::{SystemTime, UNIX_EPOCH};

  use cordis_core::lock::lock;
  use cordis_core::{Component, Context, FiberSnapshot};
  use cordis_fs::{Fs, PathInput, WatchFilter, WatchOptions, Watcher};
  use cordis_integrity::{Blake3Hash, blake3_hash};
  use cordis_package_wasm::{WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmSignatureEnvelope};
  use futures_util::future::join_all;
  use tokio::sync::{Mutex as AsyncMutex, broadcast, mpsc};
  use tokio::task::JoinHandle;

  use super::{HmrConfig, HmrError, HmrEventEnvelope, ReloadError, ReloadErrorPhase, ReloadEvent, is_css_path, is_forbidden_native_extension, is_wasm_path};
  use crate::worker::debouncer::{WatchDebouncer, run_debounced_channel_loop};

  const MAX_SIG_SIDECAR_BYTES: usize = 256 * 1024;

  #[derive(Clone)]
  struct Entry {
    component: Component,
    manifest: Arc<WasmPluginManifest>,
    observer: Option<WasmPluginObserver>,
    digest: Blake3Hash,
    sig_digest: Option<Blake3Hash>,
    manifest_digest: Option<Blake3Hash>,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Hash)]
  enum Change {
    Wasm(PathBuf),
    WasmSig(PathBuf),
    WasmManifest(PathBuf),
    Css(PathBuf, String),
  }

  type Binding = (Arc<Watcher>, Box<dyn FnOnce() + Send>);
  type DebounceSlot = (mpsc::Sender<Change>, Arc<AtomicBool>, JoinHandle<()>);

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
    template_watchers: Mutex<Vec<cordis_template::TemplateWatcher>>,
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
      for tw in std::mem::take(&mut *lock(&self.template_watchers)) {
        tw.dispose();
      }
      for (w, unsub) in std::mem::take(&mut *lock(&self.watches)) {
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
      let (events_tx, _) = broadcast::channel(64);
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
          template_watchers: Mutex::new(Vec::new()),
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
      l.resolve_manifest_fs_root(&manifest).map_err(HmrError::WasmHost)?;
      let mut map = lock(&self.inner.plugins);
      let key = map.get_key_value(p).map_or_else(|| canon(p), |(k, _)| k.clone());
      let digest = hash_bounded_file(&key, limits.max_wasm_module_bytes).unwrap_or(Blake3Hash::ZERO);
      let sig_digest = hash_sidecar(&key);
      let manifest_digest = hash_manifest_sidecar(&key);
      map.insert(key.clone(), Entry { component, manifest: Arc::new(manifest), observer, digest, sig_digest, manifest_digest });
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
      let env = HmrEventEnvelope { seq, timestamp_ms: now_ms(), event };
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

    pub fn watch_dir(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
      let input = dir.into();
      let root = fs.resolve(input.clone()).ok().filter(|u| u.scheme() == "file").and_then(|u| u.to_file_path().ok()).map(|p| canon(&p));
      let filter = WatchFilter::Predicate(Arc::new(|rel: &str, is_dir: bool| {
        let norm = rel.replace('\\', "/");
        let t = norm.trim_start_matches("./").trim_start_matches('/');
        if t.split('/').any(|seg| crate::config::DEFAULT_IGNORED_WATCH_DIRS.contains(&seg)) {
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
      let opts = WatchOptions { filter: Some(filter), ..Default::default() };
      let watcher = fs.watch(input, opts).map_err(HmrError::Fs)?;
      let (tx, overflow) = {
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
      };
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
      if let Some(tpl_svc) = self.inner.ctx.get_service::<cordis_template::TemplateService>() {
        self.attach_template_watcher(Arc::clone(&watcher), tpl_svc.cache());
      }
      Ok(watcher)
    }

    #[cfg(feature = "template")]
    fn template_invalidation_listener(&self) -> cordis_template::InvalidationListener {
      let weak_tpl = Arc::downgrade(&self.inner);
      Arc::new(move |inv| {
        if inv.path.components().any(|c| c.as_os_str().to_str().is_some_and(|s| crate::config::DEFAULT_IGNORED_WATCH_DIRS.contains(&s))) {
          return;
        }
        if inv.invalidated.is_empty() && !cordis_template::is_template_path(&inv.path) {
          return;
        }
        let Some(inner) = weak_tpl.upgrade() else { return };
        WasmHmr { inner }.publish_event(ReloadEvent::FullReload { reason: format!("template invalidated: {}", inv.path.display()) });
      })
    }

    #[cfg(feature = "template")]
    pub fn attach_template_watcher(&self, watcher: Arc<Watcher>, cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>) {
      let tw = cordis_template::TemplateWatcher::attach(watcher, cache, Some(self.template_invalidation_listener()));
      lock(&self.inner.template_watchers).push(tw);
    }

    #[cfg(feature = "template")]
    pub fn watch_template_dir(&self, fs: &Fs, dir: impl Into<PathInput>, cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>) -> Result<(), HmrError> {
      let debounce_ms = u64::try_from(self.inner.config.debounce.as_millis()).unwrap_or(u64::MAX);
      let tw = cordis_template::TemplateWatcher::watch(fs, dir, cache, Some(debounce_ms), Some(self.template_invalidation_listener())).map_err(HmrError::Fs)?;
      lock(&self.inner.template_watchers).push(tw);
      Ok(())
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
      let sidecar_base = key.parent().filter(|p| !p.as_os_str().is_empty());
      let effective_manifest = match cordis_package_wasm::load_wasm_sidecar_manifest_confined(&key, sidecar_base, crate::io::MAX_MANIFEST_FILE_BYTES) {
        Ok(Some((_, loaded))) => {
          if let Err(er) = loader.resolve_manifest_limits(&loaded).and_then(|_| loader.resolve_manifest_fs_root(&loaded)) {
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
          return ReloadEvent::Failed {
            path: pstr.clone(),
            error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: fallback_name, path: pstr, message: er.to_string(), fiber_ids: vec![] },
          };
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
        Ok(nc) => nc,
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
          for ch in batch.items {
            let ev = match ch {
              Change::Wasm(p) | Change::WasmSig(p) | Change::WasmManifest(p) => h.reload_one(&p, true).await,
              Change::Css(p, href) => ReloadEvent::CssUpdated { path: p.to_string_lossy().into_owned(), href, timestamp_ms: now_ms() },
            };
            h.publish_event(ev);
          }
        }
        true
      }
    })
    .await;
  }

  fn hash_bounded_file(path: &Path, max_bytes: usize) -> Option<Blake3Hash> {
    let bytes = crate::io::read_bounded_bytes(path, max_bytes).ok()?;
    Some(blake3_hash(&bytes))
  }

  fn hash_sidecar(wasm_path: &Path) -> Option<Blake3Hash> {
    hash_bounded_file(&WasmSignatureEnvelope::sidecar_path_for(wasm_path), MAX_SIG_SIDECAR_BYTES)
  }

  fn hash_manifest_sidecar(wasm_path: &Path) -> Option<Blake3Hash> {
    let sidecar = cordis_package_wasm::find_wasm_sidecar_manifest(wasm_path)?;
    hash_bounded_file(&sidecar, crate::io::MAX_MANIFEST_FILE_BYTES)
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

  pub(crate) fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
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

  use super::watcher::{WasmHmr, now_ms};
  use super::{HmrEventEnvelope, HmrReloadRequest, HmrReloadResponse, POSTCARD_CONTENT_TYPE, ReloadEvent, SSE_CONTENT_TYPE, decode_postcard, encode_postcard};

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
      Self { hmr, auth_token: Arc::from(token), auth_digest }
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

    fn verify(&self, tok: &str) -> bool {
      !self.auth_token.is_empty() && !tok.is_empty() && self.auth_digest == blake3_hash(tok.as_bytes())
    }

    fn has_bearer(&self, req: &web::HttpRequest) -> bool {
      single_hdr(req, "authorization", 4096).is_some_and(|raw| {
        let s = raw.trim();
        s.len() >= 7 && s.is_char_boundary(7) && s[..7].eq_ignore_ascii_case("bearer ") && self.verify(s[7..].trim_start())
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
      cookies.get(HMR_SESSION_COOKIE_NAME).is_some_and(|tok| self.verify(tok))
    }

    fn handle_client_js(&self, req: &web::HttpRequest, head: bool) -> web::HttpResponse {
      if self.auth_token.is_empty() {
        return web::HttpResponse::Unauthorized().body("unauthorized");
      }
      let opts = CookieOptions::new().with_path(HMR_EVENTS_ROUTE).with_same_site(SameSite::Strict);
      let Ok(cookie) = format_set_cookie(HMR_SESSION_COOKIE_NAME, &self.auth_token, &opts) else {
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
        let mk = |seq, event| HmrEventEnvelope { seq, timestamp_ms: now_ms(), event };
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

  #[derive(serde::Serialize)]
  struct SseWireEnvelope<'a> {
    seq: u64,
    timestamp_ms: u64,
    #[serde(rename = "type")]
    event_type: &'static str,
    event: SseEventPayload<'a>,
  }

  fn encode_sse(env: &HmrEventEnvelope) -> Bytes {
    use super::ReloadEvent;
    let payload = match &env.event {
      ReloadEvent::Connected { latest_seq } => SseEventPayload::Connected { latest_seq: *latest_seq },
      ReloadEvent::FullReload { reason } => SseEventPayload::FullReload { reason },
      ReloadEvent::Reloaded { path, plugin_name, replaced_fibers } => SseEventPayload::Reloaded { path, plugin_name, replaced_fibers: *replaced_fibers },
      ReloadEvent::Failed { path, error } => SseEventPayload::Failed { path, error },
      ReloadEvent::Skipped { path, reason } => SseEventPayload::Skipped { path, reason },
      ReloadEvent::Custom { event, payload } => SseEventPayload::Custom { event, payload },
      ReloadEvent::CssUpdated { path, href, timestamp_ms } => SseEventPayload::CssUpdated { path, href, timestamp_ms: *timestamp_ms },
    };
    let wire = SseWireEnvelope { seq: env.seq, timestamp_ms: env.timestamp_ms, event_type: env.event.event_type(), event: payload };
    let data = serde_json::to_string(&wire).unwrap_or_default();
    SseEvent::new().id(env.seq.to_string()).and_then(|e| e.event(env.event.event_type())).map(|e| Bytes::from(e.data(&data).into_bytes().to_vec())).unwrap_or_default()
  }

  #[doc(hidden)]
  pub const HMR_CLIENT_JS: &str = r##"(function(){"use strict";if(typeof window==="undefined"||typeof document==="undefined"||window.__CORDIS_HMR_CLIENT__)return;var L=new Map(),O=new Map();function on(e,h){if(typeof e!=="string"||!e||typeof h!=="function")return;var b=L.get(e);if(!b){b=new Set();L.set(e,b);}b.add(h);}function off(e,h){if(typeof e!=="string"||!e||typeof h!=="function")return;var b=L.get(e),om=O.get(e);if(b)b.delete(h);if(om){var w=om.get(h);if(w){om.delete(h);if(b)b.delete(w);if(!om.size)O.delete(e);}}if(b&&!b.size)L.delete(e);}function once(e,h){if(typeof e!=="string"||!e||typeof h!=="function")return;var om=O.get(e);if(!om){om=new Map();O.set(e,om);}if(om.has(h))return;function w(d,v){off(e,h);h(d,v);}om.set(h,w);on(e,w);}function emit(e,d,v){var b=L.get(e);if(!b||!b.size)return;for(var s=Array.from(b),i=0;i<s.length;i++)try{s[i](d,v);}catch(err){if(typeof console!=="undefined"&&typeof console.error==="function")console.error("[cordis-hmr]",err);}}window.__CORDIS_HMR_CLIENT__=Object.freeze({on:on,off:off,once:once});var OT="cordis-error-overlay",ST="cordis-hmr-status",ss=document.currentScript&&typeof document.currentScript.src==="string"?document.currentScript.src:"";function rr(p){if(!ss||typeof URL==="undefined")return p;try{var r=new URL(p,ss);return typeof window.location!=="undefined"&&r.origin===window.location.origin?p:r.toString();}catch(_){return p;}}var EU=rr("/hmr/events"),CU=rr("/hmr/client.js"),SCSS=":host{all:initial;position:fixed;right:16px;bottom:16px;z-index:2147483646;pointer-events:none;font-family:ui-monospace,monospace}.pill{display:inline-flex;align-items:center;gap:8px;padding:7px 12px;border-radius:9999px;background:rgba(20,23,31,.92);border:1px solid #303646;color:#e5e7eb;font-size:12px}.dot{width:8px;height:8px;border-radius:50%;background:#f59e0b}",OCSS=":host{all:initial;position:fixed;inset:0;z-index:2147483647;display:flex;align-items:flex-start;justify-content:center;padding:40px 20px;box-sizing:border-box;background:rgba(10,12,16,.78);font-family:ui-monospace,monospace;color:#f3f4f6;overflow:auto}.panel{width:100%;max-width:820px;background:#14171f;border:1px solid #303646;border-top:4px solid #ef4444;border-radius:10px;overflow:hidden}.header{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 18px;background:#1b1f2a;border-bottom:1px solid #2a3040}.badge{padding:3px 8px;border-radius:4px;background:rgba(239,68,68,.18);border:1px solid rgba(239,68,68,.45);color:#fca5a5;font-size:11px;font-weight:700;text-transform:uppercase}.title{margin:0;font-size:14px;font-weight:700;color:#fff}.dismiss{border:1px solid #3a4256;background:#232836;color:#e5e7eb;border-radius:6px;padding:6px 12px;font:inherit;font-size:12px;cursor:pointer}.body{padding:18px}.message{margin:0;padding:14px;border-radius:6px;background:#0d1017;border:1px solid #262c3a;color:#fecaca;font-size:13px;white-space:pre-wrap;word-break:break-word}";function el(t,c,x){var n=document.createElement(t);if(c)n.className=c;if(x!==undefined)n.textContent=x;return n;}function clr(n){while(n.firstChild)n.removeChild(n.firstChild);}if(typeof customElements!=="undefined"&&!customElements.get(OT)){class E extends HTMLElement{constructor(){super();this._s=this.attachShadow({mode:"open"});this._k=function(e){if(e&&e.key==="Escape")this.remove();}.bind(this);}connectedCallback(){window.addEventListener("keydown",this._k);}disconnectedCallback(){window.removeEventListener("keydown",this._k);}setError(err){var r=this._s;clr(r);r.appendChild(el("style","",OCSS));var p=el("div","panel"),h=el("div","header"),ph=err&&err.phase||"error",nm=err&&err.plugin_name||"unknown";p.setAttribute("role","alertdialog");h.appendChild(el("span","badge",ph));h.appendChild(el("h2","title","HMR Reload Failed: "+nm));var b=el("button","dismiss","Dismiss (Esc)"),s=this;b.type="button";b.addEventListener("click",function(){s.remove();});h.appendChild(b);p.appendChild(h);var bd=el("div","body");bd.appendChild(el("pre","message",err&&err.message||"Hot reload failed."));p.appendChild(bd);r.appendChild(p);}}customElements.define(OT,E);}if(typeof customElements!=="undefined"&&!customElements.get(ST)){class S extends HTMLElement{constructor(){super();this._s=this.attachShadow({mode:"open"});}setStatus(t){var r=this._s;clr(r);r.appendChild(el("style","",SCSS));var p=el("div","pill");p.setAttribute("role","status");p.appendChild(el("span","dot"));p.appendChild(el("span","",t));r.appendChild(p);}}customElements.define(ST,S);}function mount(t,f,a){var ex=document.querySelector(t),n=ex||document.createElement(t);if(typeof n[f]==="function")n[f](a);if(!ex){var p=document.body||document.documentElement;if(p)p.appendChild(n);}}function rm(t){var ex=document.querySelector(t);if(ex)ex.remove();}function pj(raw){try{return JSON.parse(raw);}catch(_){return null;}}function bh(){return window.location&&typeof window.location.href==="string"?window.location.href:"http://localhost/";}function ncss(raw){if(typeof raw!=="string")return"";var s=raw.trim().split("\\").join("/");if(!s)return"";if(typeof URL!=="undefined"){try{return new URL(s,bh()).pathname;}catch(_){}}var h=s.indexOf("#");if(h!==-1)s=s.slice(0,h);var q=s.indexOf("?");if(q!==-1)s=s.slice(0,q);return s.charAt(0)==="/"?s:"/"+s;}function bust(raw,ts){var st=String(ts);if(typeof URL!=="undefined"){try{var u=new URL(raw,bh());u.searchParams.set("t",st);return u.href;}catch(_){}}var h=raw.indexOf("#"),hs=h!==-1?raw.slice(h):"",bs=h!==-1?raw.slice(0,h):raw;return bs+(bs.indexOf("?")===-1?"?":"&")+"t="+encodeURIComponent(st)+hs;}function swapCss(href,ts){var t=ncss(href);if(!t||typeof document.querySelectorAll!=="function")return 0;var ls=document.querySelectorAll('link[rel="stylesheet"]'),m=0;for(var i=0;i<ls.length;i++){var l=ls[i];if(l.dataset&&l.dataset.cordisHmrPending==="1")continue;var raw=typeof l.getAttribute==="function"?l.getAttribute("href"):l.href;if(!raw||ncss(raw)!==t||!l.parentNode)continue;var nx=l.cloneNode(false);if(nx.dataset)nx.dataset.cordisHmrPending="1";nx.href=bust(raw,ts);(function(o,n){var d=false;n.onload=function(){if(d)return;d=true;if(n.dataset)delete n.dataset.cordisHmrPending;if(o.parentNode)o.parentNode.removeChild(o);};n.onerror=function(){if(d)return;d=true;if(n.parentNode)n.parentNode.removeChild(n);};})(l,nx);l.parentNode.insertBefore(nx,l.nextSibling);m++;}return m;}if(typeof EventSource==="undefined")return;var ae=new Map(),cs=null,rt=null,rd=250,rc=false;function refresh(){if(typeof fetch!=="function"){rc=false;connect();return;}fetch(CU,{method:"HEAD",credentials:"include",cache:"no-store"}).then(function(r){rc=false;if(r&&(r.ok||r.status===204))connect();else sched();}).catch(function(){rc=false;sched();});}function sched(){if(rc)return;rc=true;if(cs){cs.close();cs=null;}mount(ST,"setStatus","HMR reconnecting...");var d=rd;rd=Math.min(rd*2,5000);if(rt!==null)clearTimeout(rt);rt=setTimeout(function(){rt=null;refresh();},d);}function connect(){if(cs)cs.close();var src=new EventSource(EU,{withCredentials:true});cs=src;src.onerror=function(){if(cs===src)sched();};src.addEventListener("connected",function(e){rd=250;rm(ST);var p=pj(e.data);if(p)emit("connected",p.event,p);});src.addEventListener("failed",function(e){var p=pj(e.data);if(!p||!p.event)return;var err=p.event.error||p.event;ae.set(p.event.path||err.plugin_name||"_",err);mount(OT,"setError",err);emit("failed",p.event,p);});src.addEventListener("reloaded",function(e){var p=pj(e.data);if(!p)return;if(p.event&&p.event.path)ae.delete(p.event.path);if(!ae.size)rm(OT);else mount(OT,"setError",ae.values().next().value);emit("reloaded",p.event,p);});src.addEventListener("skipped",function(e){var p=pj(e.data);if(p)emit("skipped",p.event,p);});src.addEventListener("full-reload",function(e){var p=pj(e.data);if(p)emit("full-reload",p.event,p);window.location.reload();});src.addEventListener("custom",function(e){var p=pj(e.data);if(!p||!p.event||!p.event.event)return;var n=p.event.event,d={event:n,payload:p.event.payload||""};emit(n,d,p);if(n!=="custom")emit("custom",d,p);});src.addEventListener("css-update",function(e){var p=pj(e.data);if(!p||!p.event)return;var d=p.event,h=d.href||d.path||"",ts=d.timestamp_ms||p.timestamp_ms||Date.now();if(h)swapCss(h,ts);emit("css-update",d,p);});}connect();})();"##;
}

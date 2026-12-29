use crate::include::merge_component_inject;
#[cfg(feature = "template")]
use crate::runtime::{TemplateServiceEvent, TemplateServiceRegistry};
use crate::runtime::{WatchDebouncer, run_debounced_channel_loop};
use crate::wasm_host::{WasmDeclReloadContext, resolve_wasm_manifest_from_preread};
use crate::{
  DEFAULT_CHANNEL_CAPACITY, DEFAULT_MAX_PENDING, HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME, JS_CONTENT_TYPE, MAX_HMR_RELOAD_PATH_LEN, MAX_HMR_RELOAD_PATHS,
  MAX_HMR_SSE_SUBSCRIBERS, MAX_MANIFEST_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, POSTCARD_CONTENT_TYPE, decode_postcard, ensure, now_epoch_ms,
};
use cordis_core::{Component as CoreComponent, Context, FiberSnapshot, lock::lock};
use cordis_fs::{Fs, FsError, PathInput, WatchFilter, WatchOptions, Watcher, non_empty_parent};
use cordis_integrity::{Blake3Hash, blake3_hash, encode_hex_lower};
use cordis_package_wasm::{
  CompileOptions, ComponentOptions, WasmHostError, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmSource, is_forbidden_native_extension, is_wasm_path, wasm_signature_sidecar_path,
};
use cordis_server::cookie::{CookieOptions, SameSite, parse_cookie_header_into};
use cordis_server::sse::SseEvent;
use cordis_server::{CompressionConfig, Request, Response, Server, ServerConfig, ServerError, async_middleware};
use futures_util::{future::join_all, stream};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{Mutex as AsyncMutex, broadcast, mpsc};
use tokio::task::JoinHandle;
use url::{Host, Url};
pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(50);
pub const DEFAULT_MAX_WAIT: Duration = Duration::from_millis(250);
pub fn is_css_path(path: &str) -> bool {
  let clean = path.split(['#', '?']).next().unwrap_or(path).trim().as_bytes();
  clean.len() > 4 && clean[clean.len() - 4..].eq_ignore_ascii_case(b".css") && !matches!(clean[clean.len() - 5], b'/' | b'\\')
}
pub const fn loopback_bind_addr(port: u16) -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}
#[derive(Debug, Clone)]
pub struct HmrConfig {
  pub debounce: Duration,
  pub max_wait: Duration,
  pub max_pending: usize,
  pub channel_capacity: usize,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadErrorPhase {
  Compile,
  SettleRollback,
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
impl fmt::Display for ReloadError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "[{:?}:{}] {}", self.phase, self.plugin_name, self.message)
  }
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
#[cfg(feature = "template")]
type TemplateCacheSnapshot = (usize, Arc<std::sync::RwLock<cordis_template::TemplateCache>>, Option<Arc<cordis_template::TemplateService>>, Option<PathBuf>, Option<PathBuf>, HashSet<PathBuf>);
#[cfg(feature = "template")]
struct TrackedTemplateCache {
  cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>,
  service: Option<Arc<cordis_template::TemplateService>>,
  root_dir: Option<PathBuf>,
  canon_root: Option<PathBuf>,
  known_paths: HashSet<PathBuf>,
  registry_refs: usize,
  watchers: HashMap<usize, cordis_template::TemplateWatcher>,
  child_disposables: HashMap<u64, cordis_core::Disposable>,
}
#[cfg(feature = "template")]
impl TrackedTemplateCache {
  fn new(
    cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>, service: Option<Arc<cordis_template::TemplateService>>, root_dir: Option<PathBuf>, canon_root: Option<PathBuf>,
    known_paths: HashSet<PathBuf>, registry_refs: usize,
  ) -> Self {
    Self { cache, service, root_dir, canon_root, known_paths, registry_refs, watchers: HashMap::new(), child_disposables: HashMap::new() }
  }
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Change {
  Wasm(PathBuf),
  WasmSig(PathBuf),
  WasmManifest(PathBuf),
  Css(PathBuf, String),
  #[cfg(feature = "template")]
  Template(PathBuf, cordis_fs::WatchEventKind),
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
      let unsubs = std::mem::take(&mut *lock(&self.template_registry_unsubs));
      unsubs.into_values().for_each(|u| u());
      let caches = std::mem::take(&mut *lock(&self.template_caches));
      for entry in caches.into_values() {
        entry.child_disposables.into_values().for_each(|d| _ = d.dispose_sync());
        entry.watchers.values().for_each(cordis_template::TemplateWatcher::dispose);
      }
    }
    let watches = std::mem::take(&mut *lock(&self.watches));
    watches.into_iter().for_each(|(w, _, u)| _ = (u(), w.dispose()));
    #[cfg(feature = "template")]
    {
      let _ = lock(&self.watch_fs).take();
    }
    let deb = lock(&self.debounce).take();
    deb.into_iter().for_each(|(_, _, t)| t.abort());
  }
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
        #[cfg(feature = "template")]
        watch_fs: Mutex::new(None),
        debounce: Mutex::new(None),
      }),
    }
  }
  pub fn with_defaults(ctx: Context, loader: WasmPluginLoader) -> Self {
    Self::new(ctx, loader, HmrConfig::default())
  }
  pub fn register(&self, path: impl AsRef<Path>, component: CoreComponent, manifest: WasmPluginManifest, observer: Option<WasmPluginObserver>) -> Result<PathBuf, HmrError> {
    self.register_with_reload_context(path, component, manifest, observer, None)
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
  pub fn register_with_reload_context(
    &self, path: impl AsRef<Path>, component: CoreComponent, manifest: WasmPluginManifest, observer: Option<WasmPluginObserver>, reload_context: Option<WasmDeclReloadContext>,
  ) -> Result<PathBuf, HmrError> {
    let p = path.as_ref();
    let s = p.to_string_lossy();
    ensure(!(is_forbidden_native_extension(&s)), || HmrError::ForbiddenNativeExtension(p.to_path_buf()))?;
    ensure(is_wasm_path(&s), || HmrError::Invalid(format!("only .wasm: {}", p.display())))?;
    let l = &self.inner.loader;
    manifest.validate().map_err(HmrError::WasmHost)?;
    let limits = crate::wasm_host::validate_manifest_policy(l, &manifest).map_err(HmrError::WasmHost)?;
    let existing_key = lock(&self.inner.plugins).get_key_value(p).map(|(k, _)| k.clone());
    let key = existing_key.unwrap_or_else(|| Self::canon(p));
    let (digest, sig_digest, manifest_digest) = (
      Self::hash_bounded_file(&key, limits.max_wasm_module_bytes).unwrap_or(Blake3Hash::ZERO),
      Self::hash_bounded_file(&wasm_signature_sidecar_path(&key), MAX_SIGNATURE_FILE_BYTES),
      cordis_package_wasm::find_wasm_sidecar_manifest(&key).and_then(|p| Self::hash_bounded_file(&p, MAX_MANIFEST_FILE_BYTES)),
    );
    let canon_sidecar_base = reload_context.as_ref().and_then(|rc| rc.base_dir.as_deref()).or_else(|| non_empty_parent(&key)).and_then(|b| std::fs::canonicalize(b).ok()).map(Arc::<Path>::from);
    let entry = Entry {
      #[cfg(feature = "builder")]
      source_component_id: component.id(),
      component,
      generation: 1,
      manifest: Arc::new(manifest),
      observer,
      digest,
      sig_digest,
      manifest_digest,
      canon_sidecar_base,
      reload_context,
    };
    lock(&self.inner.plugins).insert(key.clone(), entry);
    Ok(key)
  }
  pub fn unregister(&self, path: impl AsRef<Path>) -> bool {
    let p = path.as_ref();
    lock(&self.inner.plugins).remove(p).is_some() || {
      let c = Self::canon(p);
      c != p && lock(&self.inner.plugins).remove(&c).is_some()
    }
  }
  pub fn get_component(&self, path: impl AsRef<Path>) -> Option<CoreComponent> {
    self.with_entry(path.as_ref(), |e| e.component.clone())
  }
  #[cfg(feature = "builder")]
  pub(crate) fn registered_paths(&self) -> Vec<PathBuf> {
    lock(&self.inner.plugins).keys().cloned().collect()
  }
  #[cfg(any(feature = "builder", feature = "template"))]
  pub(crate) fn is_dir_watched(&self, canon_dir: &Path) -> bool {
    lock(&self.inner.watches).iter().any(|(_, root, _)| root.as_deref().is_some_and(|r| canon_dir.starts_with(r)))
  }
  #[cfg(feature = "builder")]
  pub(crate) fn source_component_id(&self, path: impl AsRef<Path>) -> Option<u64> {
    self.with_entry(path.as_ref(), |e| e.source_component_id)
  }
  pub fn component_generation(&self, path: impl AsRef<Path>) -> Option<u64> {
    self.with_entry(path.as_ref(), |e| e.generation)
  }
  pub fn latest_observer(&self, path: impl AsRef<Path>) -> Option<WasmPluginObserver> {
    self.with_entry(path.as_ref(), |e| e.observer.clone()).flatten()
  }
  pub fn manifest(&self, path: impl AsRef<Path>) -> Option<Arc<WasmPluginManifest>> {
    self.with_entry(path.as_ref(), |e| Arc::clone(&e.manifest))
  }
  fn with_entry<R>(&self, p: &Path, f: impl FnOnce(&Entry) -> R) -> Option<R> {
    let map = lock(&self.inner.plugins);
    map.get(p).or_else(|| map.get(&Self::canon(p))).map(f)
  }
  async fn find_async(&self, p: &Path) -> Option<(PathBuf, Entry)> {
    if let Some((k, v)) = lock(&self.inner.plugins).get_key_value(p) {
      return Some((k.clone(), v.clone()));
    }
    let owned = p.to_path_buf();
    let c = tokio::task::spawn_blocking(move || Self::canon(&owned)).await.unwrap_or_else(|_| p.to_path_buf());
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
    ensure(ok && payload.len() <= 64 * 1024, || HmrError::Invalid(format!("invalid custom event: {event:?}")))?;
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
        let t = tokio::spawn(Self::debounce_loop(Arc::downgrade(&self.inner), rx, Arc::clone(&ov), self.inner.config.clone()));
        *slot = Some((tx.clone(), Arc::clone(&ov), t));
        (tx, ov)
      }
    }
  }
  fn watch_dir_options(&self) -> WatchOptions {
    let filter = WatchFilter::Predicate(Arc::new(|rel: &str, is_dir: bool| {
      let norm: std::borrow::Cow<'_, str> = if rel.contains('\\') { std::borrow::Cow::Owned(rel.replace('\\', "/")) } else { std::borrow::Cow::Borrowed(rel) };
      let t = norm.trim_start_matches("./").trim_start_matches('/');
      let false = t.split('/').any(crate::runtime::is_default_ignored_watch_dir) else { return false };
      let false = is_dir else { return true };
      #[cfg(feature = "template")]
      let is_tpl = cordis_template::is_template_path(Path::new(t));
      #[cfg(not(feature = "template"))]
      let is_tpl = false;
      !t.is_empty()
        && (is_tpl
          || is_css_path(t)
          || is_wasm_path(t)
          || t.strip_suffix(".sig").or_else(|| t.strip_suffix(".SIG")).is_some_and(is_wasm_path)
          || t.rsplit('/').next().and_then(Self::sidecar_manifest_wasm_name).is_some())
    }));
    let d_ms = u64::try_from(self.inner.config.debounce.as_millis()).unwrap_or(u64::MAX);
    WatchOptions { filter: Some(filter), debounce_ms: Some((d_ms / 4).clamp(10, 40).min(d_ms.max(1))), recursive: true }
  }
  fn finish_watch_dir(&self, watcher: Arc<Watcher>, root: Option<PathBuf>) -> Arc<Watcher> {
    let (tx, overflow) = self.ensure_debounce_sender();
    let weak = Arc::downgrade(&self.inner);
    let closure_root = root.clone();
    let unsub = watcher.on_change(move |url| {
      let Some(inner) = weak.upgrade() else { return };
      let true = url.scheme() == "file" else {
        return drop(WasmHmr { inner }.publish_event(ReloadEvent::Skipped { path: url.to_string(), reason: "non-file:// URL".into() }));
      };
      let Ok(p) = url.to_file_path() else { return };
      let fname = p.file_name().and_then(|n| n.to_str());
      let ch = if let Some(stem) = fname.and_then(|f| f.strip_suffix(".sig").or_else(|| f.strip_suffix(".SIG"))).filter(|s| is_wasm_path(s)) {
        Change::WasmSig(Self::canon(&p.with_file_name(stem)))
      } else if let Some(wasm_name) = fname.and_then(Self::sidecar_manifest_wasm_name) {
        Change::WasmManifest(Self::canon(&p.with_file_name(wasm_name)))
      } else {
        let c = Self::canon(&p);
        let cs = c.to_string_lossy();
        if is_css_path(&cs) {
          let rel = closure_root.as_deref().and_then(|r| c.strip_prefix(r).ok()).unwrap_or_else(|| c.file_name().map(Path::new).unwrap_or(&c));
          Change::Css(c.clone(), format!("/{}", rel.to_string_lossy().replace('\\', "/")))
        } else if is_wasm_path(&cs) {
          Change::Wasm(c)
        } else {
          return;
        }
      };
      matches!(tx.try_send(ch), Err(mpsc::error::TrySendError::Full(_))).then(|| overflow.store(true, Ordering::Release));
    });
    lock(&self.inner.watches).push((Arc::clone(&watcher), root, unsub));
    #[cfg(feature = "template")]
    {
      self.inner.ctx.get_service::<cordis_template::TemplateService>().into_iter().for_each(|s| self.attach_template_watcher_with_service(Arc::clone(&watcher), s.cache(), Some(s.into_inner())));
      let wkey = Arc::as_ptr(&watcher) as usize;
      let caches: Vec<_> = lock(&self.inner.template_caches).iter().filter(|(_, e)| !e.watchers.contains_key(&wkey)).map(|(&k, e)| (k, e.root_dir.clone(), Arc::clone(&e.cache))).collect();
      self.attach_template_watchers(caches.into_iter().map(|(k, r, c)| (k, Arc::clone(&watcher), r, c)));
    }
    watcher
  }
  fn resolve_file_root(fs: &Fs, input: &PathInput) -> Option<PathBuf> {
    fs.resolve(input.clone()).ok().filter(|u| u.scheme() == "file").and_then(|u| u.to_file_path().ok())
  }
  pub fn watch_dir(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
    #[cfg(feature = "template")]
    self.record_watch_fs(fs);
    let input = dir.into();
    let root = Self::resolve_file_root(fs, &input).map(|p| Self::canon(&p));
    Ok(self.finish_watch_dir(fs.watch_with(input, self.watch_dir_options()).map_err(HmrError::Fs)?, root))
  }
  pub async fn watch_dir_async(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
    #[cfg(feature = "template")]
    self.record_watch_fs(fs);
    let input = dir.into();
    let root = if let Some(p) = Self::resolve_file_root(fs, &input) { tokio::task::spawn_blocking(move || Self::canon(&p)).await.ok() } else { None };
    Ok(self.finish_watch_dir(fs.watch_async_with(input, self.watch_dir_options()).await.map_err(HmrError::Fs)?, root))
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
      (ks.sort(), ks).1
    } else {
      paths.iter().map(PathBuf::from).collect()
    };
    let canonicalized = tokio::task::spawn_blocking(move || targets.into_iter().map(|raw| (Self::canon(&raw), raw)).collect::<Vec<_>>()).await.unwrap_or_default();
    let (mut seen, mut out) = (HashSet::new(), Vec::with_capacity(canonicalized.len()));
    for (c, raw) in canonicalized {
      let ev = if !seen.insert(c) { ReloadEvent::Skipped { path: raw.to_string_lossy().into_owned(), reason: "duplicate".into() } } else { self.reload_one(&raw, false).await };
      out.push(self.publish_event(ev).event);
    }
    out
  }
  async fn reload_one(&self, raw: &Path, skip_unchanged: bool) -> ReloadEvent {
    let s = raw.to_string_lossy().into_owned();
    let false = (is_forbidden_native_extension(&s) || !is_wasm_path(&s)) else { return ReloadEvent::Skipped { path: s, reason: "non-.wasm or forbidden ext".into() } };
    let Some((key, e)) = self.find_async(raw).await else { return ReloadEvent::Skipped { path: s, reason: "not registered".into() } };
    let pstr = key.to_string_lossy().into_owned();
    let (loader, comps) = (&self.inner.loader, &self.inner.ctx);
    let fallback_name = Some(e.manifest.name.trim()).filter(|n| !n.is_empty()).unwrap_or("wasm-plugin").to_owned();
    let mk_err = |name: &str, phase, message, fiber_ids| ReloadEvent::Failed { path: pstr.clone(), error: ReloadError { phase, plugin_name: name.to_owned(), path: pstr.clone(), message, fiber_ids } };
    let compile_err = |name: &str, msg| mk_err(name, ReloadErrorPhase::Compile, msg, vec![]);
    let (prep_key, prep_loader, prep_fallback, prep_rc, prep_manifest) = (key.clone(), loader.clone(), fallback_name.clone(), e.reload_context.clone(), Arc::clone(&e.manifest));
    let (prev_generation, prev_sig_digest, prev_manifest_digest, prev_canon_base) = (e.generation, e.sig_digest, e.manifest_digest, e.canon_sidecar_base.clone());
    let prep_res = tokio::task::spawn_blocking(move || {
      let sidecar_base = prep_rc.as_ref().and_then(|rc| rc.base_dir.as_deref()).or_else(|| non_empty_parent(&prep_key));
      let read_cap = prep_loader.resolve_manifest_limits(&prep_manifest).map_or(crate::MAX_WASM_FILE_BYTES, |l| l.max_wasm_module_bytes).max(crate::MAX_WASM_FILE_BYTES);
      let bundle = match Self::read_reload_bundle(&prep_key, prep_loader.module_root(), prep_rc.as_ref().and_then(|rc| rc.base_dir.as_deref()), sidecar_base, prev_canon_base.as_deref(), read_cap) {
        Ok(b) => b,
        Err(err) => return (None, None, Err(err.to_string())),
      };
      let (cur_sig, cur_man) = (bundle.sig_bytes.as_deref().map(blake3_hash), bundle.manifest_bytes.as_deref().map(blake3_hash));
      let (sig_same, man_same) = (cur_sig == prev_sig_digest, cur_man == prev_manifest_digest);
      let res = (|| -> Result<_, String> {
        let effective = if prev_generation > 1 && sig_same && man_same {
          prep_manifest
        } else {
          let decoded = crate::wasm_host::decode_optional_sidecar(bundle.manifest_path.as_deref(), bundle.manifest_bytes.as_deref())?;
          match (&prep_rc, decoded) {
            (Some(rc), dec) => {
              resolve_wasm_manifest_from_preread((&prep_fallback, &rc.decl), &prep_loader, rc.preloaded_manifest.as_ref(), dec, bundle.sig_path.as_deref(), &rc.cli_inject, rc.ignore_decl_id)
                .map(Arc::new)
                .map_err(|er| format!("{}: {}", er.0, er.1))?
            }
            (None, Some((_, loaded))) => {
              crate::wasm_host::validate_manifest_policy(&prep_loader, &loaded).map_err(|er| er.to_string())?;
              Arc::new(loaded)
            }
            (None, None) => prep_manifest,
          }
        };
        let detached_env = (prep_loader.trust_policy() == cordis_package_wasm::WasmTrustPolicy::Strict && effective.signature.is_none())
          .then(|| bundle.sig_bytes.as_deref().map(|b| cordis_package_wasm::decode_wasm_envelope(b).map_err(|e| e.to_string())))
          .flatten()
          .transpose()?;
        let max_bytes = prep_loader.resolve_manifest_limits(&effective).map_or(crate::MAX_WASM_FILE_BYTES, |l| l.max_wasm_module_bytes);
        ensure(bundle.wasm_bytes.len() <= max_bytes, || WasmHostError::FileTooLarge { path: prep_key.clone(), actual_bytes: bundle.wasm_bytes.len() as u64, max_bytes }.to_string())?;
        Ok((effective, bundle.wasm_bytes, detached_env))
      })();
      (cur_sig, cur_man, res)
    })
    .await;
    let (cur_sig_digest, cur_manifest_digest, prep_inner) = match prep_res {
      Ok(v) => v,
      Err(e) => return compile_err(&fallback_name, format!("reload preparation task failed: {e}")),
    };
    let (sig_unchanged, manifest_unchanged) = (cur_sig_digest == e.sig_digest, cur_manifest_digest == e.manifest_digest);
    let invalidate_digests = || {
      if (!sig_unchanged || !manifest_unchanged)
        && let Some(slot) = lock(&self.inner.plugins).get_mut(&key)
      {
        (!sig_unchanged).then(|| slot.sig_digest = Some(Blake3Hash::ZERO));
        (!manifest_unchanged).then(|| slot.manifest_digest = Some(Blake3Hash::ZERO));
      }
    };
    let (effective_manifest, preread_wasm, detached_envelope) = match prep_inner {
      Ok(v) => v,
      Err(msg) => return (invalidate_digests(), compile_err(&fallback_name, msg)).1,
    };
    let name = Some(effective_manifest.name.trim()).filter(|n| !n.is_empty()).map_or(fallback_name, str::to_owned);
    let skip = (skip_unchanged && sig_unchanged && manifest_unchanged && e.digest != Blake3Hash::ZERO).then_some(e.digest);
    let source = WasmSource::bytes(name.clone(), preread_wasm);
    let comp = match loader.compile(source, CompileOptions { envelope: detached_envelope, manifest: Some((*effective_manifest).clone()), skip_if_digest: skip }).await {
      Ok(Some(c)) => c,
      Ok(None) => return ReloadEvent::Skipped { path: pstr, reason: "artifact digest unchanged".into() },
      Err(er) => return (invalidate_digests(), compile_err(&name, er.to_string())).1,
    };
    let (digest, obs) = (comp.digest(), (e.observer.is_some() || e.reload_context.as_ref().is_some_and(|rc| !rc.http_routes.is_empty())).then(WasmPluginObserver::new));
    let replace_res = (|| -> Result<_, String> {
      let nc = loader.into_component(comp, ComponentOptions { manifest: Some((*effective_manifest).clone()), observer: obs.clone(), ..ComponentOptions::default() }).map_err(|e| e.to_string())?;
      let inj = merge_component_inject(nc.inject_deps(), e.reload_context.as_ref().map_or_else(|| e.component.inject_deps().clone(), |rc| rc.decl_inject.clone()));
      let base_comp = nc.with_inject(inj);
      let new_comp = if let (Some(rc), Some(observer)) = (&e.reload_context, &obs)
        && !rc.http_routes.is_empty()
      {
        crate::wasm_host::wrap_component_with_wasi_http_routes(base_comp, observer.clone(), &rc.http_routes).map_err(|e| e.to_string())?
      } else {
        base_comp
      };
      Ok((comps.try_replace(&e.component, new_comp.clone()).map_err(|e| e.to_string())?, new_comp))
    })();
    let (fibers, new_comp) = match replace_res {
      Ok(v) => v,
      Err(msg) => return compile_err(&name, msg),
    };
    let snaps = join_all(fibers.iter().map(|f| f.settle())).await;
    let (ids, msgs): (Vec<_>, Vec<_>) = fibers.iter().zip(snaps).filter(|(_, s)| !matches!(s, FiberSnapshot::Active)).map(|(f, s)| (f.id(), format!("fiber #{}: {s:?}", f.id()))).unzip();
    if !ids.is_empty() {
      let rest = comps.replace(&new_comp, e.component);
      let _ = join_all(rest.iter().map(|f| f.settle())).await;
      return mk_err(&name, ReloadErrorPhase::SettleRollback, msgs.join("; "), ids);
    }
    _ = lock(&self.inner.plugins).get_mut(&key).map(|slot| {
      (slot.component, slot.generation, slot.manifest, slot.observer, slot.digest, slot.sig_digest, slot.manifest_digest) =
        (new_comp, slot.generation + 1, effective_manifest, obs, digest, cur_sig_digest, cur_manifest_digest);
    });
    ReloadEvent::Reloaded { path: pstr, plugin_name: name, replaced_fibers: fibers.len() }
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
            h.publish_event(h.reload_one(&p, false).await);
          }
          #[cfg(feature = "template")]
          let _ = h.rescan_all_template_caches().await;
          h.publish_event(ReloadEvent::FullReload { reason: "watch queue overflow".into() });
        } else {
          #[cfg(feature = "template")]
          let mut template_events: Vec<(PathBuf, cordis_fs::WatchEventKind)> = Vec::new();
          for ch in batch.items {
            match ch {
              Change::Wasm(p) | Change::WasmSig(p) | Change::WasmManifest(p) => _ = h.publish_event(h.reload_one(&p, true).await),
              Change::Css(p, href) => _ = h.publish_event(ReloadEvent::CssUpdated { path: p.to_string_lossy().into_owned(), href, timestamp_ms: now_epoch_ms() }),
              #[cfg(feature = "template")]
              Change::Template(p, kind) => template_events.push((p, kind)),
            }
          }
          #[cfg(feature = "template")]
          if !template_events.is_empty() {
            let (touched, errors) = h.reload_template_paths(&template_events).await;
            if !errors.is_empty() {
              errors.into_iter().for_each(|error| _ = h.publish_event(ReloadEvent::Failed { path: error.path.clone(), error }));
            } else if touched {
              let d = template_events[0].0.display();
              let reason = if template_events.len() == 1 { format!("template invalidated: {d}") } else { format!("{} templates invalidated (including {d})", template_events.len()) };
              h.publish_event(ReloadEvent::FullReload { reason });
            }
          }
        }
        true
      }
    })
    .await;
  }
  fn read_reload_bundle(
    wasm_path: &Path, module_root: Option<&Path>, rc_base_dir: Option<&Path>, sidecar_base: Option<&Path>, prev_canon_base: Option<&Path>, max_wasm_bytes: usize,
  ) -> Result<cordis_package_wasm::ConfinedWasmBundle, WasmHostError> {
    let Some(root) = module_root else {
      return crate::wasm_host::read_confined_wasm_bundle_with_canon(wasm_path, sidecar_base, prev_canon_base, false, max_wasm_bytes);
    };
    let canon_root = std::fs::canonicalize(root).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to canonicalize wasm module root {}: {e}", root.display())))?;
    let raw_rel = if !wasm_path.is_absolute() {
      wasm_path
    } else if let Ok(r) = wasm_path.strip_prefix(&canon_root) {
      r
    } else if let Ok(r) = wasm_path.strip_prefix(root) {
      r
    } else {
      let matched = wasm_path.ancestors().skip(1).find_map(|anc| (std::fs::canonicalize(anc).ok().as_deref() == Some(canon_root.as_path())).then(|| wasm_path.strip_prefix(anc).ok()).flatten());
      let Some(r) = matched else {
        return Err(WasmHostError::CapabilityDenied(format!("wasm module path {} escapes configured module root {}", wasm_path.display(), canon_root.display())));
      };
      r
    };
    if let Some(rc_base) = rc_base_dir {
      let canon_rc = match prev_canon_base {
        Some(c) => std::borrow::Cow::Borrowed(c),
        None => std::borrow::Cow::Owned(
          std::fs::canonicalize(rc_base).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to canonicalize wasm sidecar base directory {}: {e}", rc_base.display())))?,
        ),
      };
      if wasm_path.is_absolute() && wasm_path.strip_prefix(canon_rc.as_ref()).is_err() && wasm_path.strip_prefix(rc_base).is_err() {
        return Err(WasmHostError::CapabilityDenied(format!("wasm module path {} escapes base directory {}", wasm_path.display(), canon_rc.display())));
      }
    }
    cordis_package_wasm::read_confined_wasm_bundle(raw_rel, Some(&canon_root), max_wasm_bytes, MAX_SIGNATURE_FILE_BYTES, MAX_MANIFEST_FILE_BYTES)
  }
  fn hash_bounded_file(path: &Path, max_bytes: usize) -> Option<Blake3Hash> {
    cordis_fs::read_bounded_bytes(path, max_bytes).ok().map(|b| blake3_hash(&b))
  }
  fn canon(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
  }
  fn sidecar_manifest_wasm_name(file_name: &str) -> Option<String> {
    let stem = file_name.len().checked_sub(9).filter(|&i| file_name[i..].eq_ignore_ascii_case(".postcard")).map(|i| &file_name[..i])?;
    let false = is_wasm_path(stem) else { return Some(stem.to_owned()) };
    stem.len().checked_sub(9).filter(|&i| i > 0 && stem[i..].eq_ignore_ascii_case(".manifest")).map(|i| format!("{}.wasm", &stem[..i]))
  }
}
#[cfg(feature = "template")]
impl WasmHmr {
  fn watcher_roots(watcher: &Watcher, cached_canon: Option<&Path>) -> (PathBuf, PathBuf) {
    let fp = watcher.url().to_file_path();
    let raw = Self::normalize_watch_path(&fp.as_ref().map_or_else(|()| PathBuf::from(watcher.url().path()), Clone::clone));
    let canon = cached_canon.filter(|_| fp.is_ok()).map(Self::normalize_watch_path).unwrap_or_else(|| raw.clone());
    (raw, canon)
  }
  fn normalize_watch_path(path: &Path) -> PathBuf {
    path.components().filter(|c| !matches!(c, std::path::Component::CurDir)).collect()
  }
  fn is_dir_recovery_kind(kind: cordis_fs::WatchEventKind) -> bool {
    matches!(kind, cordis_fs::WatchEventKind::CreateDir | cordis_fs::WatchEventKind::RemoveDir | cordis_fs::WatchEventKind::Any)
  }
  fn strip_template_root<'a>(cp: &'a Path, root_dir: Option<&Path>, watcher_roots: &[(PathBuf, PathBuf)]) -> Option<&'a Path> {
    root_dir.map_or_else(|| watcher_roots.iter().find_map(|(_, c)| cp.strip_prefix(c).ok()), |cr| cp.strip_prefix(cr).ok())
  }
  pub fn attach_template_watcher(&self, watcher: Arc<Watcher>, cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>) {
    self.attach_template_watcher_with_service(watcher, cache, None);
  }
  fn reload_template_entry(
    cache: &std::sync::RwLock<cordis_template::TemplateCache>, service: Option<&Arc<cordis_template::TemplateService>>, key: &Path, source: &str,
  ) -> Result<(), cordis_template::TemplateError> {
    service.map_or_else(|| cordis_core::lock::write(cache).reload_source(key, source).map(|_| ()), |svc| svc.register_template(key, source).map(|_| ()))
  }
  fn snapshot_template_caches(&self) -> Vec<TemplateCacheSnapshot> {
    lock(&self.inner.template_caches).iter().map(|(&k, e)| (k, Arc::clone(&e.cache), e.service.clone(), e.root_dir.clone(), e.canon_root.clone(), e.known_paths.clone())).collect()
  }
  fn apply_updated_template_known(&self, updated: Vec<(usize, HashSet<PathBuf>)>) {
    let mut map = lock(&self.inner.template_caches);
    updated.into_iter().for_each(|(ckey, known)| _ = map.get_mut(&ckey).map(|e| e.known_paths = known));
  }
  fn attach_template_watchers(&self, items: impl IntoIterator<Item = (usize, Arc<Watcher>, Option<PathBuf>, Arc<std::sync::RwLock<cordis_template::TemplateCache>>)>) {
    let mut stale = Vec::new();
    for (cache_key, watcher, root_dir, cache) in items {
      let opts = cordis_template::TemplateWatchOptions { root_dir, eviction: cordis_template::TemplateWatchEviction::OnRemoveOnly, debounce_ms: None };
      let tw = cordis_template::TemplateWatcher::attach_with_options(Arc::clone(&watcher), cache, opts, Some(self.template_invalidation_listener(&watcher)));
      match lock(&self.inner.template_caches).get_mut(&cache_key) {
        Some(entry) => stale.extend(entry.watchers.insert(Arc::as_ptr(&watcher) as usize, tw)),
        None => stale.push(tw),
      }
    }
    stale.iter().for_each(cordis_template::TemplateWatcher::dispose);
  }
  fn template_invalidation_listener(&self, watcher: &Watcher) -> cordis_template::InvalidationListener {
    let (tx, overflow) = self.ensure_debounce_sender();
    let wptr = std::ptr::from_ref(watcher) as usize;
    let cached = lock(&self.inner.watches).iter().find(|(w, _, _)| Arc::as_ptr(w) as usize == wptr).and_then(|(_, r, _)| r.clone());
    let (raw_root, canonical_root) = Self::watcher_roots(watcher, cached.as_deref());
    Arc::new(move |inv| {
      let norm_path = Self::normalize_watch_path(&inv.path);
      let rel = norm_path.strip_prefix(&canonical_root).or_else(|_| norm_path.strip_prefix(&raw_root)).unwrap_or(&norm_path);
      let false = (rel.components().any(|c| c.as_os_str().to_str().is_some_and(crate::runtime::is_default_ignored_watch_dir))
        || (!Self::is_dir_recovery_kind(inv.kind) && inv.invalidated.is_empty() && !cordis_template::is_template_path(&inv.path)))
      else {
        return;
      };
      matches!(tx.try_send(Change::Template(inv.path, inv.kind)), Err(mpsc::error::TrySendError::Full(_))).then(|| overflow.store(true, Ordering::Release));
    })
  }
  fn template_compile_error(key: &Path, path: &Path, message: impl Into<String>) -> ReloadError {
    ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: key.to_string_lossy().into_owned(), path: path.to_string_lossy().into_owned(), message: message.into(), fiber_ids: Vec::new() }
  }
  fn seed_known_paths_in_dir(cache: &std::sync::RwLock<cordis_template::TemplateCache>, root: &Path) -> HashSet<PathBuf> {
    let Ok(canon_root) = std::fs::canonicalize(root) else { return HashSet::new() };
    let Ok(anchor) = cordis_fs::open_dir_nofollow(&canon_root) else { return HashSet::new() };
    let guard = cordis_core::lock::read(cache);
    let max_art = guard.max_artifacts();
    let mut out = HashSet::new();
    for (rel, full) in crate::runtime::collect_template_paths_in_dir(&canon_root, &anchor, max_art) {
      if guard.get_by_path(&rel).is_some() {
        out.insert(rel);
      } else if guard.get_by_path(&full).is_some() {
        out.insert(full);
      }
    }
    out
  }
  pub fn active_watchers(&self) -> Vec<Arc<Watcher>> {
    lock(&self.inner.watches).iter().map(|(w, _, _)| Arc::clone(w)).collect()
  }
  fn record_watch_fs(&self, fs: &Fs) {
    let mut slot = lock(&self.inner.watch_fs);
    if slot.is_none() {
      *slot = Some((fs.clone(), None));
    }
  }
  fn ensure_watch_fs(&self) -> Option<Fs> {
    let mut slot = lock(&self.inner.watch_fs);
    if let Some((ref fs, _)) = *slot {
      return Some(fs.clone());
    }
    let fs = Fs::new();
    let guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).ok()?;
    *slot = Some((fs.clone(), Some(guard)));
    Some(fs)
  }
  fn ensure_template_root_watched(&self, root_dir: &Path, canon_root: Option<&Path>) {
    let Some(canon_dir) = canon_root.map(Path::to_path_buf).or_else(|| cordis_fs::canonicalize_best_effort(root_dir)) else { return };
    if !canon_dir.is_dir() || self.is_dir_watched(&canon_dir) || tokio::runtime::Handle::try_current().is_err() {
      return;
    }
    if let Some(fs) = self.ensure_watch_fs()
      && let Ok(url) = Url::from_directory_path(&canon_dir)
    {
      let _ = self.watch_dir(&fs, url);
    }
  }
  fn on_template_cache_added(
    &self, cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>, service: Option<Arc<cordis_template::TemplateService>>, root_dir: Option<PathBuf>, initial_paths: Vec<PathBuf>,
  ) {
    let (ckey, canon_root) = (Arc::as_ptr(&cache) as usize, root_dir.as_deref().and_then(cordis_fs::canonicalize_best_effort));
    let seeded: HashSet<PathBuf> = if !initial_paths.is_empty() {
      initial_paths.into_iter().collect()
    } else if let Some(r) = canon_root.as_deref().or(root_dir.as_deref()) {
      Self::seed_known_paths_in_dir(&cache, r)
    } else {
      HashSet::new()
    };
    let (needs_attach, root_updated, effective_root, effective_canon) = {
      let mut map = lock(&self.inner.template_caches);
      match map.get_mut(&ckey) {
        Some(e) => {
          let root_updated = e.root_dir.is_none() && root_dir.is_some();
          root_updated.then(|| e.canon_root = canon_root.clone());
          (e.root_dir, e.service) = (e.root_dir.take().or(root_dir), e.service.take().or(service));
          e.known_paths.extend(seeded);
          let z = e.registry_refs == 0 || root_updated;
          e.registry_refs = e.registry_refs.saturating_add(1);
          (z, root_updated, e.root_dir.clone(), e.canon_root.clone())
        }
        None => {
          let (r, c) = (root_dir.clone(), canon_root.clone());
          map.insert(ckey, TrackedTemplateCache::new(Arc::clone(&cache), service, root_dir, canon_root, seeded, 1));
          (true, false, r, c)
        }
      }
    };
    if let Some(ref root) = effective_root {
      self.ensure_template_root_watched(root, effective_canon.as_deref());
    }
    let true = needs_attach else { return };
    let existing: HashSet<usize> = lock(&self.inner.template_caches).get(&ckey).map(|e| e.watchers.keys().copied().collect()).unwrap_or_default();
    let watchers: Vec<Arc<Watcher>> = lock(&self.inner.watches).iter().filter(|(w, _, _)| !existing.contains(&(Arc::as_ptr(w) as usize)) || root_updated).map(|(w, _, _)| Arc::clone(w)).collect();
    self.attach_template_watchers(watchers.into_iter().map(|w| (ckey, w, effective_root.clone(), Arc::clone(&cache))));
  }
  fn prune_template_cache_watchers(inner: &Inner, ckey: usize, remove_fid: Option<u64>, dec_registry: bool) {
    let to_dispose = {
      let mut map = lock(&inner.template_caches);
      match map.get_mut(&ckey) {
        Some(e) => {
          _ = (remove_fid.and_then(|fid| e.child_disposables.remove(&fid)), dec_registry.then(|| e.registry_refs = e.registry_refs.saturating_sub(1)));
          if e.registry_refs == 0 && e.child_disposables.is_empty() { map.remove(&ckey).map(|e| e.watchers.into_values().collect::<Vec<_>>()).unwrap_or_default() } else { Vec::new() }
        }
        None => Vec::new(),
      }
    };
    to_dispose.iter().for_each(cordis_template::TemplateWatcher::dispose);
  }
  fn register_registry_service(&self, registry: &TemplateServiceRegistry, svc: Arc<cordis_template::TemplateService>) {
    let cache = svc.cache();
    let (root, paths) = registry.cache_info(&cache);
    self.on_template_cache_added(cache, Some(svc), root, paths);
  }
  fn template_max_source_bytes(service: Option<&Arc<cordis_template::TemplateService>>) -> usize {
    service.map_or(cordis_template::DEFAULT_MAX_SOURCE_BYTES, |s| s.max_source_bytes())
  }
  fn template_scan_roots(root_dir: Option<&PathBuf>, fallback: &[PathBuf]) -> Vec<PathBuf> {
    root_dir.map_or_else(|| fallback.to_vec(), |r| vec![r.clone()])
  }
  pub fn bind_template_registry(&self, registry: &TemplateServiceRegistry) {
    let reg_key = registry.identity_key();
    let false = lock(&self.inner.template_registry_unsubs).contains_key(&reg_key) else { return };
    let (weak, reg_cb) = (Arc::downgrade(&self.inner), registry.clone());
    let (initial, unsub) = registry.subscribe(move |ev| {
      let Some(inner) = weak.upgrade() else { return };
      match ev {
        TemplateServiceEvent::Added(svc) => WasmHmr { inner }.register_registry_service(&reg_cb, svc),
        TemplateServiceEvent::Removed(svc) => Self::prune_template_cache_watchers(&inner, Arc::as_ptr(&svc.cache()) as usize, None, true),
      }
    });
    let mut unsubs = lock(&self.inner.template_registry_unsubs);
    let std::collections::hash_map::Entry::Vacant(v) = unsubs.entry(reg_key) else { return unsub() };
    v.insert(unsub);
    drop(unsubs);
    initial.into_iter().for_each(|svc| self.register_registry_service(registry, svc));
  }
  fn attach_template_watcher_with_service(&self, watcher: Arc<Watcher>, cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>, mut service: Option<Arc<cordis_template::TemplateService>>) {
    let (ckey, wkey) = (Arc::as_ptr(&cache) as usize, Arc::as_ptr(&watcher) as usize);
    let cached_root = lock(&self.inner.watches).iter().find(|(w, _, _)| Arc::as_ptr(w) as usize == wkey).and_then(|(_, r, _)| r.clone());
    let (_, watcher_canon) = Self::watcher_roots(&watcher, cached_root.as_deref());
    let seeded = Self::seed_known_paths_in_dir(&cache, &watcher_canon);
    let root_dir = {
      let mut map = lock(&self.inner.template_caches);
      let entry = map.entry(ckey).or_insert_with(|| TrackedTemplateCache::new(Arc::clone(&cache), service.take(), None, None, HashSet::new(), 0));
      entry.service.is_none().then(|| entry.service = service.take());
      entry.known_paths.extend(seeded);
      let false = entry.watchers.contains_key(&wkey) else { return };
      entry.root_dir.clone()
    };
    self.attach_template_watchers([(ckey, watcher, root_dir, cache)]);
  }
  pub fn attach_child_template_watchers<I: IntoIterator<Item = cordis_core::Fiber>>(&self, watcher: &Arc<Watcher>, children: I) -> usize {
    let (root_key, wkey, mut seen) =
      (self.inner.ctx.get_service::<cordis_template::TemplateService>().map(|svc| Arc::as_ptr(&svc.cache()) as usize), Arc::as_ptr(watcher) as usize, HashSet::<usize>::new());
    for fiber in children {
      let false = matches!(fiber.state(), cordis_core::FiberState::Disposed | cordis_core::FiberState::Unloading | cordis_core::FiberState::Failed) else { continue };
      let Some(fctx) = self.inner.ctx.fiber_context(&fiber) else { continue };
      let Some(svc) = fctx.get_service::<cordis_template::TemplateService>() else { continue };
      let (cache, fid) = (svc.cache(), fiber.id());
      let ckey = Arc::as_ptr(&cache) as usize;
      let false = root_key == Some(ckey) else { continue };
      let (has_watcher, has_child) = lock(&self.inner.template_caches).get(&ckey).map_or((false, false), |e| (e.watchers.contains_key(&wkey), e.child_disposables.contains_key(&fid)));
      (!has_watcher && seen.insert(ckey)).then(|| self.attach_template_watcher_with_service(Arc::clone(watcher), cache, Some(svc.into_inner())));
      if !has_child {
        let weak = Arc::downgrade(&self.inner);
        match fctx.on_dispose(move || {
          weak.upgrade().into_iter().for_each(|i| Self::prune_template_cache_watchers(&i, ckey, Some(fid), false));
          Ok(())
        }) {
          Ok(disp) => {
            let stale = if let Some(e) = lock(&self.inner.template_caches).get_mut(&ckey) { e.child_disposables.insert(fid, disp) } else { Some(disp) };
            stale.into_iter().for_each(|d| _ = d.dispose_sync());
          }
          Err(_) => Self::prune_template_cache_watchers(&self.inner, ckey, None, false),
        }
      }
    }
    seen.len()
  }
  fn resolve_anchored_read_target(
    norm_path: &Path, canon_path: Option<&Path>, raw_root_dir: Option<&Path>, canon_root_dir: Option<&Path>, watcher_roots: &[(PathBuf, PathBuf)],
  ) -> Option<(PathBuf, PathBuf)> {
    let strip = |p: &Path, base: &Path| p.strip_prefix(base).ok().filter(|r| !r.as_os_str().is_empty()).map(Path::to_path_buf);
    let try_pair = |raw: Option<&Path>, canon: &Path| {
      strip(norm_path, canon).or_else(|| raw.and_then(|r| strip(norm_path, r))).or_else(|| canon_path.and_then(|cp| strip(cp, canon))).map(|rel| (canon.to_path_buf(), rel))
    };
    if let Some(cr) = canon_root_dir { try_pair(raw_root_dir, cr) } else { watcher_roots.iter().find_map(|(raw, canon)| try_pair(Some(raw), canon)) }
  }
  fn resolve_cache_key(cache: &std::sync::RwLock<cordis_template::TemplateCache>, canon_path: Option<&Path>, root_dir: Option<&Path>, watcher_roots: &[(PathBuf, PathBuf)]) -> Option<PathBuf> {
    let cp = canon_path?;
    let false = (root_dir.is_none() && (cordis_core::lock::read(cache).get_by_path(cp).is_some() || watcher_roots.is_empty())) else { return Some(cp.to_path_buf()) };
    Self::strip_template_root(cp, root_dir, watcher_roots).filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf)
  }
  fn evict_removed_dir(
    cache: &std::sync::RwLock<cordis_template::TemplateCache>, canon_path: Option<&Path>, root_dir: Option<&Path>, watcher_roots: &[(PathBuf, PathBuf)], known: &mut HashSet<PathBuf>,
  ) {
    let Some(cp) = canon_path else { return };
    let rel_prefix = Self::strip_template_root(cp, root_dir, watcher_roots);
    let evicted: Vec<PathBuf> = known.iter().filter(|k| rel_prefix.is_some_and(|p| p.as_os_str().is_empty() || k.starts_with(p)) || k.starts_with(cp)).cloned().collect();
    let false = evicted.is_empty() else { return };
    let mut guard = cordis_core::lock::write(cache);
    evicted.into_iter().for_each(|k| _ = (guard.remove_path(&k), known.remove(&k)));
  }
  fn apply_template_read(
    cache: &std::sync::RwLock<cordis_template::TemplateCache>, service: Option<&Arc<cordis_template::TemplateService>>, key: PathBuf, full_path: &Path,
    read_res: Result<&str, (std::io::ErrorKind, &str)>, known: &mut HashSet<PathBuf>, errors: &mut Vec<ReloadError>,
  ) -> bool {
    match read_res {
      Ok(src) => match Self::reload_template_entry(cache, service, &key, src) {
        Ok(()) => _ = known.insert(key),
        Err(err) => errors.push(Self::template_compile_error(&key, full_path, err.to_string())),
      },
      Err((std::io::ErrorKind::NotFound, _)) => return true,
      Err((_, err)) => errors.push(Self::template_compile_error(&key, full_path, format!("failed to read template: {err}"))),
    }
    false
  }
  fn recovery_cache_key(cache: &std::sync::RwLock<cordis_template::TemplateCache>, root_dir: Option<&Path>, prev_known: &HashSet<PathBuf>, rel: &Path, full_path: &Path) -> PathBuf {
    if root_dir.is_none() && !prev_known.contains(rel) && (prev_known.contains(full_path) || cordis_core::lock::read(cache).get_by_path(full_path).is_some()) {
      full_path.to_path_buf()
    } else {
      rel.to_path_buf()
    }
  }
  fn restore_evicted_templates(
    cache: &std::sync::RwLock<cordis_template::TemplateCache>, service: Option<&Arc<cordis_template::TemplateService>>, root_dir: Option<&Path>, scan_roots: &[PathBuf],
    pre_evict_known: Option<&HashSet<PathBuf>>, known: &mut HashSet<PathBuf>, errors: &mut Vec<ReloadError>,
  ) {
    let (max_art, max_source_bytes) = (cordis_core::lock::read(cache).max_artifacts(), Self::template_max_source_bytes(service));
    let (mut disk_paths, mut any_scanned) = (HashSet::new(), false);
    for root in scan_roots {
      let Ok(canon_root) = std::fs::canonicalize(root) else { continue };
      let Ok(anchor) = cordis_fs::open_dir_nofollow(&canon_root) else { continue };
      any_scanned = true;
      for (rel, full_path) in crate::runtime::collect_template_paths_in_dir(&canon_root, &anchor, max_art) {
        let key = Self::recovery_cache_key(cache, root_dir, pre_evict_known.unwrap_or(known), &rel, &full_path);
        disk_paths.insert(rel.clone());
        disk_paths.insert(full_path.clone());
        let read_res = cordis_fs::read_bounded_string_in_dir(&anchor, &rel, &full_path, max_source_bytes).map_err(|e| (e.kind(), e.to_string()));
        let missing = Self::apply_template_read(cache, service, key, &full_path, read_res.as_deref().map_err(|(k, s)| (*k, s.as_str())), known, errors);
        if missing {
          _ = (disk_paths.remove(&rel), disk_paths.remove(&full_path));
        }
      }
    }
    if any_scanned {
      let stale: Vec<PathBuf> = known.iter().filter(|k| !disk_paths.contains(*k)).cloned().collect();
      if !stale.is_empty() {
        let mut guard = cordis_core::lock::write(cache);
        stale.into_iter().for_each(|k| _ = (guard.remove_path(&k), known.remove(&k)));
      }
    }
  }
  pub async fn reload_template_paths(&self, events: &[(PathBuf, cordis_fs::WatchEventKind)]) -> (bool, Vec<ReloadError>) {
    let roots: Vec<(PathBuf, PathBuf)> = lock(&self.inner.watches).iter().map(|(w, cached, _)| Self::watcher_roots(w, cached.as_deref())).collect();
    let caches = self.snapshot_template_caches();
    let false = (caches.is_empty() || events.is_empty()) else { return (false, Vec::new()) };
    let mut raw_seen: cordis_integrity::FxHashSet<(&Path, cordis_fs::WatchEventKind)> = cordis_integrity::FxHashSet::with_capacity_and_hasher(events.len().min(64), Default::default());
    let events_owned: Vec<(PathBuf, cordis_fs::WatchEventKind)> = events.iter().filter(|(p, k)| raw_seen.insert((p.as_path(), *k))).cloned().collect();
    let (updated, outcome) = tokio::task::spawn_blocking(move || {
      let (mut out, mut any_touched, mut errors, watcher_scan_roots) = (Vec::with_capacity(caches.len()), false, Vec::new(), roots.iter().map(|(_, c)| c.clone()).collect::<Vec<_>>());
      let cap = events_owned.len().min(64);
      let (mut canon_cache, mut seen_events, mut prepared) =
        (cordis_integrity::FxHashMap::with_capacity_and_hasher(cap, Default::default()), cordis_integrity::FxHashSet::with_capacity_and_hasher(cap, Default::default()), Vec::with_capacity(cap));
      for (path, kind) in events_owned {
        let norm_path = Self::normalize_watch_path(&path);
        if seen_events.insert((norm_path.clone(), kind)) {
          let canon_path = canon_cache.entry(norm_path.clone()).or_insert_with(|| cordis_fs::canonicalize_best_effort(&path)).clone();
          let is_tpl = cordis_template::is_template_path(&norm_path);
          prepared.push((path, norm_path, canon_path, kind, is_tpl));
        }
      }
      type IoErrInfo = (std::io::ErrorKind, String);
      let mut anchor_cache: cordis_integrity::FxHashMap<PathBuf, Result<cordis_fs::CapDir, IoErrInfo>> = Default::default();
      let mut source_cache: cordis_integrity::FxHashMap<(usize, PathBuf, PathBuf, usize), Result<String, IoErrInfo>> = Default::default();
      for (ckey, cache, service, root_dir, canon_root, mut known) in caches {
        let (mut touched, mut needs_dir_recovery, mut pre_evict_known, raw_root, canon_root) =
          (false, false, None::<HashSet<PathBuf>>, root_dir.as_deref().map(Self::normalize_watch_path), canon_root.or_else(|| root_dir.as_deref().and_then(cordis_fs::canonicalize_best_effort)));
        let root_ref = canon_root.as_deref();
        let false = (root_dir.is_some() && root_ref.is_none()) else { continue };
        let max_source_bytes = Self::template_max_source_bytes(service.as_ref());
        for (ev_idx, (path, norm_path, canon_path, kind, is_tpl)) in prepared.iter().enumerate() {
          if Self::is_dir_recovery_kind(*kind) && root_ref.map_or_else(|| canon_path.is_some(), |cr| canon_path.as_deref().is_some_and(|cp| cp.starts_with(cr))) {
            if root_dir.is_none() && pre_evict_known.is_none() {
              pre_evict_known = Some(known.clone());
            }
            Self::evict_removed_dir(&cache, canon_path.as_deref(), root_ref, &roots, &mut known);
            (needs_dir_recovery, touched) = (true, true);
            let true = *is_tpl else { continue };
          }
          let Some(key) = Self::resolve_cache_key(&cache, canon_path.as_deref(), root_ref, &roots) else { continue };
          let Some((anchor_root, rel_path)) = Self::resolve_anchored_read_target(norm_path, canon_path.as_deref(), raw_root.as_deref(), root_ref, &roots) else { continue };
          touched = true;
          let read_res = source_cache.entry((ev_idx, anchor_root.clone(), rel_path.clone(), max_source_bytes)).or_insert_with(|| {
            let anchor = anchor_cache.entry(anchor_root.clone()).or_insert_with(|| cordis_fs::open_dir_nofollow(&anchor_root).map_err(|e| (e.kind(), e.to_string())));
            match anchor {
              Ok(dir) => cordis_fs::read_bounded_string_in_dir(dir, &rel_path, path, max_source_bytes).map_err(|e| (e.kind(), e.to_string())),
              Err(err) => Err(err.clone()),
            }
          });
          if Self::apply_template_read(&cache, service.as_ref(), key.clone(), path, read_res.as_deref().map_err(|(k, s)| (*k, s.as_str())), &mut known, &mut errors) {
            _ = (cordis_core::lock::write(&cache).remove_path(&key), known.remove(&key));
          }
        }
        needs_dir_recovery.then(|| {
          Self::restore_evicted_templates(
            &cache,
            service.as_ref(),
            root_dir.as_deref(),
            &Self::template_scan_roots(root_dir.as_ref(), &watcher_scan_roots),
            pre_evict_known.as_ref(),
            &mut known,
            &mut errors,
          );
        });
        touched.then(|| _ = (any_touched = true, out.push((ckey, known))));
      }
      (out, (any_touched, errors))
    })
    .await
    .unwrap_or_default();
    self.apply_updated_template_known(updated);
    outcome
  }
  #[doc(hidden)]
  pub fn tracked_template_known_paths(&self, cache: &Arc<std::sync::RwLock<cordis_template::TemplateCache>>) -> Option<HashSet<PathBuf>> {
    lock(&self.inner.template_caches).get(&(Arc::as_ptr(cache) as usize)).map(|e| e.known_paths.clone())
  }
  pub async fn rescan_all_template_caches(&self) -> Vec<ReloadError> {
    let roots: Vec<PathBuf> = lock(&self.inner.watches).iter().map(|(w, cached, _)| Self::watcher_roots(w, cached.as_deref()).1).collect();
    let caches = self.snapshot_template_caches();
    let false = caches.is_empty() else { return Vec::new() };
    let (updated, errors) = tokio::task::spawn_blocking(move || {
      let mut all_errors = Vec::new();
      let updated = caches
        .into_iter()
        .map(|(ckey, cache, service, root_dir, _, prev_known)| {
          let scan_roots = Self::template_scan_roots(root_dir.as_ref(), &roots);
          let (max_art, max_source_bytes, mut root_failed, mut disk_files, mut disk_set, mut known_ok) =
            (cordis_core::lock::read(&cache).max_artifacts(), Self::template_max_source_bytes(service.as_ref()), false, Vec::new(), HashSet::new(), HashSet::new());
          for root in &scan_roots {
            let (loaded, read_errs) = crate::runtime::read_templates_under_dir(root, max_art, max_source_bytes);
            for (rel, full_path, err) in read_errs {
              let is_root = rel.as_os_str().is_empty();
              if is_root {
                root_failed = true;
              }
              if err.kind() != std::io::ErrorKind::NotFound {
                let key = if is_root { rel } else { Self::recovery_cache_key(&cache, root_dir.as_deref(), &prev_known, &rel, &full_path) };
                all_errors.push(Self::template_compile_error(&key, &full_path, format!("failed to read template: {err}")));
                if !is_root {
                  if prev_known.contains(&key) {
                    known_ok.insert(key.clone());
                  }
                  disk_set.insert(key);
                }
              }
            }
            for (rel, full_path, src) in loaded {
              let key = Self::recovery_cache_key(&cache, root_dir.as_deref(), &prev_known, &rel, &full_path);
              disk_set.insert(key.clone()).then(|| disk_files.push((key, full_path, src)));
            }
          }
          if !root_failed {
            let mut w = cordis_core::lock::write(&cache);
            prev_known.iter().filter(|old| !disk_set.contains(*old)).for_each(|old| _ = w.remove_path(old));
          }
          for (rel, full_path, src) in disk_files {
            match Self::reload_template_entry(&cache, service.as_ref(), &rel, &src) {
              Ok(()) => _ = known_ok.insert(rel),
              Err(err) => {
                if prev_known.contains(&rel) {
                  known_ok.insert(rel.clone());
                }
                all_errors.push(Self::template_compile_error(&rel, &full_path, err.to_string()));
              }
            }
          }
          if root_failed {
            known_ok.extend(prev_known);
          }
          (ckey, known_ok)
        })
        .collect();
      (updated, all_errors)
    })
    .await
    .unwrap_or_default();
    self.apply_updated_template_known(updated);
    errors.iter().cloned().for_each(|error| _ = self.publish_event(ReloadEvent::Failed { path: error.path.clone(), error }));
    errors
  }
}
#[derive(Clone)]
struct Entry {
  component: CoreComponent,
  #[cfg(feature = "builder")]
  source_component_id: u64,
  generation: u64,
  manifest: Arc<WasmPluginManifest>,
  observer: Option<WasmPluginObserver>,
  digest: Blake3Hash,
  sig_digest: Option<Blake3Hash>,
  manifest_digest: Option<Blake3Hash>,
  canon_sidecar_base: Option<Arc<Path>>,
  reload_context: Option<WasmDeclReloadContext>,
}
type WatchEntry = (Arc<Watcher>, Option<PathBuf>, Box<dyn FnOnce() + Send>);
type DebounceTask = (mpsc::Sender<Change>, Arc<AtomicBool>, JoinHandle<()>);
struct Inner {
  ctx: Context,
  loader: WasmPluginLoader,
  config: HmrConfig,
  plugins: Mutex<HashMap<PathBuf, Entry>>,
  reload_lock: AsyncMutex<()>,
  events_tx: broadcast::Sender<HmrEventEnvelope>,
  next_seq: AtomicU64,
  watches: Mutex<Vec<WatchEntry>>,
  #[cfg(feature = "template")]
  template_caches: Mutex<HashMap<usize, TrackedTemplateCache>>,
  #[cfg(feature = "template")]
  template_registry_unsubs: Mutex<HashMap<usize, Box<dyn FnOnce() + Send>>>,
  #[cfg(feature = "template")]
  watch_fs: Mutex<Option<(Fs, Option<cordis_fs::MountGuard>)>>,
  debounce: Mutex<Option<DebounceTask>>,
}
#[derive(Clone)]
pub struct WasmHmr {
  inner: Arc<Inner>,
}
#[derive(Clone)]
pub struct HmrHttpControl {
  hmr: WasmHmr,
  auth_token: Arc<str>,
  auth_digest: Blake3Hash,
  events_cookie_token: Arc<str>,
  events_cookie_digest: Blake3Hash,
  sse_permits: Arc<tokio::sync::Semaphore>,
}
pub struct HmrServerHandle {
  addr: SocketAddr,
  ctx: Context,
  server: Server,
}
impl HmrHttpControl {
  const CLIENT_JS: &str = include_str!("../assets/hmr_client.js");
  fn random_hex_token_32() -> Result<String, HmrError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| HmrError::Invalid(format!("OS CSPRNG unavailable for HMR token generation: {e}")))?;
    Ok(encode_hex_lower(&bytes))
  }
  pub fn try_new(hmr: WasmHmr) -> Result<Self, HmrError> {
    Self::try_with_token(hmr, Self::random_hex_token_32()?)
  }
  pub fn with_max_sse_subscribers(mut self, max: usize) -> Self {
    self.sse_permits = Arc::new(tokio::sync::Semaphore::new(max));
    self
  }
  fn fail_closed(hmr: WasmHmr) -> Self {
    let d = blake3_hash(b"cordis-hmr-csprng-unavailable");
    Self { hmr, auth_token: Arc::from(""), auth_digest: d, events_cookie_token: Arc::from(""), events_cookie_digest: d, sse_permits: Arc::new(tokio::sync::Semaphore::new(MAX_HMR_SSE_SUBSCRIBERS)) }
  }
  pub fn new(hmr: WasmHmr) -> Self {
    Self::try_new(hmr.clone()).unwrap_or_else(|_| Self::fail_closed(hmr))
  }
  pub fn with_token(hmr: WasmHmr, token: impl Into<String>) -> Self {
    Self::try_with_token(hmr.clone(), token).unwrap_or_else(|_| Self::fail_closed(hmr))
  }
  pub fn auth_token(&self) -> &str {
    &self.auth_token
  }
  fn verify_digest(expected_non_empty: bool, expected_digest: Blake3Hash, tok: &str) -> bool {
    expected_non_empty && !tok.is_empty() && expected_digest == blake3_hash(tok.as_bytes())
  }
  fn apply_cors(res: &Response, req: &Request) {
    Self::single_hdr(req, "origin", 128).map(str::trim).filter(|o| Self::is_loopback(o, false)).into_iter().for_each(|o| {
      res.set_header("access-control-allow-origin", o).set_header("access-control-allow-credentials", "true").set_header("vary", "Origin");
    });
  }
  fn single_hdr<'a>(req: &'a Request, name: &str, max: usize) -> Option<&'a str> {
    let vals = req.headers().get_all(name);
    (vals.len() == 1 && vals[0].len() <= max).then(|| vals[0])
  }
  pub fn try_with_token(hmr: WasmHmr, token: impl Into<String>) -> Result<Self, HmrError> {
    let token = token.into();
    let (auth_digest, ect) = (blake3_hash(token.as_bytes()), if token.is_empty() { String::new() } else { Self::random_hex_token_32()? });
    let (ecd, sem) = (blake3_hash(ect.as_bytes()), Arc::new(tokio::sync::Semaphore::new(MAX_HMR_SSE_SUBSCRIBERS)));
    Ok(Self { hmr, auth_token: Arc::from(token), auth_digest, events_cookie_token: Arc::from(ect), events_cookie_digest: ecd, sse_permits: sem })
  }
  pub fn mount(&self, ctx: &Context, server: &Server) -> Result<Arc<cordis_server::FallbackHandle>, ServerError> {
    let ctrl = self.clone();
    server.fallback(
      ctx,
      async_middleware(move |req, res, _next| {
        let ctrl = ctrl.clone();
        async move { ctrl.handle_request(&req, &res).await.map(|()| None) }
      }),
    )
  }
  fn has_bearer(&self, req: &Request) -> bool {
    Self::single_hdr(req, "authorization", 4096).is_some_and(|raw| {
      let s = raw.trim();
      s.len() >= 7 && s.is_char_boundary(7) && s[..7].eq_ignore_ascii_case("bearer ") && Self::verify_digest(!self.auth_token.is_empty(), self.auth_digest, s[7..].trim_start())
    })
  }
  fn has_cookie(&self, req: &Request) -> bool {
    let (mut bytes, mut pairs, mut cookies) = (0usize, 0usize, HashMap::new());
    for raw in req.headers().get_all("cookie") {
      (bytes, pairs) = (bytes + raw.len(), pairs + raw.split(';').filter(|s| s.contains('=')).count());
      let true = (bytes <= 4096 && pairs <= 64) else { return false };
      parse_cookie_header_into(raw, &mut cookies);
    }
    cookies.get(HMR_SESSION_COOKIE_NAME).is_some_and(|tok| Self::verify_digest(!self.events_cookie_token.is_empty(), self.events_cookie_digest, tok))
  }
  fn reply_text(res: &Response, code: u16, msg: impl Into<String>) -> Result<(), ServerError> {
    res.status(code).text(msg);
    Ok(())
  }
  pub async fn handle_request(&self, req: &Request, res: &Response) -> Result<(), ServerError> {
    res.status(200);
    let true = Self::is_valid_loopback_request(req) else { return Self::reply_text(res, 403, "forbidden") };
    match (req.method(), req.path()) {
      ("GET" | "HEAD", HMR_CLIENT_ROUTE) => return self.handle_client_js(req, res, req.method() == "HEAD"),
      ("GET", HMR_EVENTS_ROUTE) if self.has_bearer(req) || self.has_cookie(req) => self.handle_events(req, res),
      ("POST", HMR_RELOAD_ROUTE) if self.has_bearer(req) => return self.handle_reload(req, res).await,
      _ if !self.has_bearer(req) => return Self::reply_text(res, 401, "unauthorized"),
      _ => return Self::reply_text(res, 404, "not found"),
    }
    Ok(())
  }
  fn handle_client_js(&self, req: &Request, res: &Response, head: bool) -> Result<(), ServerError> {
    let false = (self.auth_token.is_empty() || self.events_cookie_token.is_empty()) else { return Self::reply_text(res, 401, "unauthorized") };
    let opts = CookieOptions::new().with_path(HMR_EVENTS_ROUTE).with_same_site(SameSite::Strict);
    res.set_header("cache-control", "no-store");
    let Ok(()) = res.set_cookie(HMR_SESSION_COOKIE_NAME, &self.events_cookie_token, &opts).map(|_| ()) else { return Self::reply_text(res, 500, "invalid cookie") };
    if head {
      _ = (Self::apply_cors(res, req), res.no_content())
    } else {
      _ = res.set_header("content-type", JS_CONTENT_TYPE).bytes(Self::CLIENT_JS.as_bytes())
    }
    Ok(())
  }
  async fn handle_reload(&self, req: &Request, res: &Response) -> Result<(), ServerError> {
    let true = Self::single_hdr(req, "content-type", 256).and_then(|r| r.split(';').next()).is_some_and(|m| m.trim().eq_ignore_ascii_case(POSTCARD_CONTENT_TYPE)) else {
      return Self::reply_text(res, 415, "requires application/x-postcard");
    };
    let Ok(body) = req.bytes().await.map_err(|e| Self::reply_text(res, 400, e.to_string())) else { return Ok(()) };
    let parsed = if body.is_empty() {
      HmrReloadRequest::default()
    } else {
      let Ok(v) = decode_postcard::<HmrReloadRequest>(&body).map_err(|e| Self::reply_text(res, 400, e.to_string())) else { return Ok(()) };
      v
    };
    let true = parsed.paths.len() <= MAX_HMR_RELOAD_PATHS else { return Self::reply_text(res, 400, format!("too many reload paths (max {MAX_HMR_RELOAD_PATHS})")) };
    let false = parsed.paths.iter().any(|p| p.len() > MAX_HMR_RELOAD_PATH_LEN) else {
      return Self::reply_text(res, 400, format!("reload path exceeds maximum length of {MAX_HMR_RELOAD_PATH_LEN} bytes"));
    };
    res.postcard(&HmrReloadResponse { results: self.hmr.reload_paths(&parsed.paths).await }).map(|_| ())
  }
  fn handle_events(&self, req: &Request, res: &Response) {
    let Ok(permit) = Arc::clone(&self.sse_permits).try_acquire_owned() else {
      Self::apply_cors(res, req);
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
          Ok(env) => (s = env.seq, env).1,
          Err(RecvError::Lagged(n)) => mk(s, ReloadEvent::FullReload { reason: format!("lagged {n}") }),
          Err(RecvError::Closed) => return None,
        }
      };
      Some((Self::encode_sse(&env), (false, rx, s, permit)))
    });
    Self::apply_cors(res, req);
    res.sse(body);
  }
  fn is_valid_loopback_request(req: &Request) -> bool {
    let true = Self::single_hdr(req, "host", 128).is_some_and(|h| {
      let h = h.trim();
      let false = (h.is_empty() || h.contains(['/', '?', '#', '@', '\\'])) else { return false };
      let (mut buf, end) = ([0u8; 7 + 128], 7 + h.len());
      _ = (buf[..7].copy_from_slice(b"http://"), buf[7..end].copy_from_slice(h.as_bytes()));
      std::str::from_utf8(&buf[..end]).is_ok_and(|url| Self::is_loopback(url, false))
    }) else {
      return false;
    };
    let allow_ss = matches!((req.method(), req.path()), ("GET" | "HEAD", HMR_CLIENT_ROUTE) | ("GET", HMR_EVENTS_ROUTE));
    let saw_ss = match req.headers().get_all("sec-fetch-site").as_slice() {
      [] => false,
      [t] if t.len() <= 32 => match t.trim() {
        s if s.eq_ignore_ascii_case("same-origin") || s.eq_ignore_ascii_case("none") => false,
        s if allow_ss && s.eq_ignore_ascii_case("same-site") => true,
        _ => return false,
      },
      _ => return false,
    };
    [("origin", 128, false), ("referer", 2048, true)].into_iter().all(|(n, max, ap)| req.headers().get_all(n).into_iter().all(|s| s.len() <= max && Self::is_loopback(s.trim(), ap)))
      && (!saw_ss || req.headers().has("origin") || req.headers().has("referer"))
  }
  fn is_loopback(raw: &str, allow_path: bool) -> bool {
    let Some(url) = (!raw.contains('\\')).then(|| Url::parse(raw).ok()).flatten() else { return false };
    let true = (matches!(url.scheme(), "http" | "https") && url.username().is_empty() && url.password().is_none() && url.port() != Some(0)) else { return false };
    let after = raw.get(url.scheme().len() + 3..).unwrap_or("");
    let false = after.split(['/', '?', '#']).next().unwrap_or("").contains('@') else { return false };
    let ok = match url.host() {
      Some(Host::Domain(h)) => h.eq_ignore_ascii_case("localhost"),
      Some(Host::Ipv4(Ipv4Addr::LOCALHOST)) => after.starts_with("127.0.0.1"),
      Some(Host::Ipv6(std::net::Ipv6Addr::LOCALHOST)) => after.starts_with("[::1]"),
      _ => false,
    };
    ok && (allow_path || (url.path() == "/" && url.query().is_none() && url.fragment().is_none() && !raw.ends_with(['/', ':', '?', '#'])))
  }
  fn encode_sse(env: &HmrEventEnvelope) -> Result<SseEvent, ServerError> {
    #[derive(Serialize)]
    #[serde(untagged)]
    enum SseEventBody<'a> {
      Connected { latest_seq: u64 },
      FullReload { reason: &'a str },
      Reloaded { path: &'a str, plugin_name: &'a str, replaced_fibers: usize },
      Failed { path: &'a str, error: &'a ReloadError },
      Skipped { path: &'a str, reason: &'a str },
      Custom { event: &'a str, payload: &'a str },
      CssUpdated { path: &'a str, href: &'a str, timestamp_ms: u64 },
    }
    #[derive(Serialize)]
    struct SsePayload<'a> {
      seq: u64,
      timestamp_ms: u64,
      #[serde(rename = "type")]
      kind: &'static str,
      event: SseEventBody<'a>,
    }
    let event = match &env.event {
      ReloadEvent::Connected { latest_seq } => SseEventBody::Connected { latest_seq: *latest_seq },
      ReloadEvent::FullReload { reason } => SseEventBody::FullReload { reason },
      ReloadEvent::Reloaded { path, plugin_name, replaced_fibers } => SseEventBody::Reloaded { path, plugin_name, replaced_fibers: *replaced_fibers },
      ReloadEvent::Failed { path, error } => SseEventBody::Failed { path, error },
      ReloadEvent::Skipped { path, reason } => SseEventBody::Skipped { path, reason },
      ReloadEvent::Custom { event, payload } => SseEventBody::Custom { event, payload },
      ReloadEvent::CssUpdated { path, href, timestamp_ms } => SseEventBody::CssUpdated { path, href, timestamp_ms: *timestamp_ms },
    };
    let data = serde_json::to_string(&SsePayload { seq: env.seq, timestamp_ms: env.timestamp_ms, kind: env.event.event_type(), event }).map_err(|e| ServerError::internal(e.to_string()))?;
    Ok(SseEvent::new().id(env.seq.to_string())?.event(env.event.event_type())?.data(data))
  }
}
impl HmrServerHandle {
  pub fn addr(&self) -> SocketAddr {
    self.addr
  }
  pub async fn shutdown(self) {
    self.server.close().await;
    let _ = self.ctx.fiber().dispose().await;
  }
  pub async fn start(port: u16, ctrl: HmrHttpControl) -> Result<Self, String> {
    Self::start_with_port_fallback(port, true, ctrl).await
  }
  pub async fn start_with_port_fallback(port: u16, strict_port: bool, ctrl: HmrHttpControl) -> Result<Self, String> {
    let ctx = Context::new();
    let max_port = (!strict_port && port > 0).then(|| port.saturating_add(crate::DEFAULT_DEV_PORT_FALLBACK_RANGE));
    let cfg = ServerConfig { host: "127.0.0.1".into(), port, max_port, compression: CompressionConfig::disabled(), workers: Some(1), ..ServerConfig::default() };
    let server = Server::start(&ctx, cfg).await.map_err(|e| format!("bind HMR server on {}: {e}", loopback_bind_addr(port)))?;
    if let Err(e) = ctrl.mount(&ctx, &server) {
      server.close().await;
      let _ = ctx.fiber().dispose().await;
      return Err(format!("mount HMR routes: {e}"));
    }
    Ok(Self { addr: loopback_bind_addr(server.port()), ctx, server })
  }
}

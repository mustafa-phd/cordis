use crate::include::merge_component_inject;
#[cfg(feature = "template")]
use crate::runtime::{TemplateServiceEvent, TemplateServiceRegistry};
use crate::runtime::{WatchDebouncer, run_debounced_channel_loop};
use crate::wasm_host::{WasmDeclReloadContext, resolve_wasm_manifest_from_preread};
use crate::{
  DEFAULT_CHANNEL_CAPACITY, DEFAULT_WATCH_MAX_PENDING, HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME, JS_CONTENT_TYPE, MAX_HMR_RELOAD_PATH_LEN, MAX_HMR_RELOAD_PATHS,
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
    Self { debounce: DEFAULT_DEBOUNCE, max_wait: DEFAULT_MAX_WAIT, max_pending: DEFAULT_WATCH_MAX_PENDING, channel_capacity: DEFAULT_CHANNEL_CAPACITY }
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
struct TemplateCacheSnapshot {
  key: usize,
  cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>,
  service: Option<Arc<cordis_template::TemplateService>>,
  root_dir: Option<Arc<Path>>,
  norm_root_dir: Option<Arc<Path>>,
  canon_root: Option<Arc<Path>>,
  known_paths: Arc<HashSet<PathBuf>>,
}
#[cfg(feature = "template")]
struct TrackedTemplateCache {
  cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>,
  service: Option<Arc<cordis_template::TemplateService>>,
  root_dir: Option<Arc<Path>>,
  norm_root_dir: Option<Arc<Path>>,
  canon_root: Option<Arc<Path>>,
  known_paths: Arc<HashSet<PathBuf>>,
  registry_refs: usize,
  watchers: HashMap<usize, cordis_template::TemplateWatcher>,
  child_disposables: HashMap<u64, cordis_core::Disposable>,
}
#[cfg(feature = "template")]
impl TrackedTemplateCache {
  fn new(
    cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>, service: Option<Arc<cordis_template::TemplateService>>, root_dir: Option<Arc<Path>>, norm_root_dir: Option<Arc<Path>>,
    canon_root: Option<Arc<Path>>, known_paths: HashSet<PathBuf>, registry_refs: usize,
  ) -> Self {
    Self { cache, service, root_dir, norm_root_dir, canon_root, known_paths: Arc::new(known_paths), registry_refs, watchers: HashMap::new(), child_disposables: HashMap::new() }
  }
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Change {
  Wasm(PathBuf),
  WasmSig(PathBuf),
  WasmManifest(PathBuf),
  Css(PathBuf, Option<Arc<Path>>),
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
      let pending = {
        let mut guard = lock(&self.pending_template_tasks);
        guard.0 = true;
        std::mem::take(&mut guard.1)
      };
      pending.into_iter().for_each(|t| t.abort());
      let unsubs = std::mem::take(&mut *lock(&self.template_registry_unsubs));
      unsubs.into_values().for_each(|u| u());
      let caches = std::mem::take(&mut *lock(&self.template_caches));
      for entry in caches.into_values() {
        entry.child_disposables.into_values().for_each(|d| _ = d.dispose_sync());
        entry.watchers.values().for_each(cordis_template::TemplateWatcher::dispose);
      }
    }
    let watches = std::mem::take(&mut *lock(&self.watches));
    watches.into_iter().for_each(|e| _ = ((e.unsub)(), e.watcher.dispose()));
    #[cfg(feature = "template")]
    {
      let _ = lock(&self.watch_fs).take();
    }
    let deb = lock(&self.debounce).take();
    deb.into_iter().for_each(|(_, _, t)| t.abort());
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
struct WatchEntry {
  watcher: Arc<Watcher>,
  #[cfg(any(feature = "template", feature = "builder"))]
  canon_root: Option<Arc<Path>>,
  #[cfg(feature = "template")]
  raw_root: Arc<Path>,
  #[cfg(feature = "template")]
  norm_canon_root: Arc<Path>,
  unsub: Box<dyn FnOnce() + Send>,
}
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
  #[cfg(feature = "template")]
  pending_template_tasks: Mutex<(bool, Vec<tokio::task::AbortHandle>)>,
  #[cfg(feature = "template")]
  active_template_tasks: Arc<tokio::sync::watch::Sender<usize>>,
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

mod reload;
mod server;
mod watch;

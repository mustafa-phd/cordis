use crate::config::{InterpolationIssue, SourceLocation, builtin_service_feature};
#[cfg(feature = "template")]
use crate::wasm_host::parse_template_intercept;
use crate::wasm_host::{WasmManifestRegistry, WasmPluginTable, WasmSpawnerState, parse_fs_intercept, parse_logger_intercept};
use crate::yaml::{PatchOptions, YamlError, apply_patches, overlay_layers_to_patches, parse_overlay_yaml, resolve_overlay_paths};
use crate::{DEFAULT_ENV_SEPARATOR, GROUP_NAME, MAX_CONFIG_FILE_BYTES, ensure};
use cordis_core::{AggregateError, Component as CoreComponent, Context, CoreError, EffectOutput, Fiber, FiberOptions, FiberSnapshot, FiberState, Inject, RealmId, Service, lock::lock};
use cordis_fs::{Fs, FsError, FsErrorCode, PathInput, WatchFilter, WatchOptions, Watcher};
use cordis_integrity::{Blake3Hash, FxHashMap, FxHashSet, IntegrityError, IntegrityLedger, blake3_hash};
use cordis_logger::LoggerService;
use cordis_package_wasm::is_wasm_path;
use cordis_spec::value::{ConfigValue, PathSegment};
#[cfg(feature = "template")]
use cordis_template::TEMPLATE_SERVICE_NAME;
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use url::Url;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticWarning {
  pub format: String,
  pub args: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostError {
  pub code: String,
  pub message: String,
  pub location: Option<SourceLocation>,
}
#[derive(Debug, Clone)]
pub struct IncludeConfig {
  pub path: String,
  pub mode: Option<String>,
  pub initial: Option<Vec<ConfigValue>>,
  pub patches: Vec<PatchOptions>,
  pub watch: bool,
  pub env: Option<Arc<HashMap<String, String>>>,
  pub env_prefix: Option<String>,
  pub env_separator: String,
  pub cli_overrides: Vec<(String, String)>,
  pub wasm_manifests: HashMap<String, cordis_package_wasm::WasmPluginManifest>,
  pub wasm_inject: Vec<String>,
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), not(feature = "template")))]
const TEMPLATE_SERVICE_NAME: &str = "std:template";
pub const SPEC_SERVICE_NAME: &str = "std:spec";
const SERVER_SERVICE_NAME: &str = "std:server";
const HTTP_SERVICE_NAME: &str = "std:http";
pub(crate) type OciMaterializer = Arc<dyn Fn(Vec<ConfigValue>) -> std::pin::Pin<Box<dyn Future<Output = Result<Vec<ConfigValue>, String>> + Send>> + Send + Sync>;
pub fn group_members(value: &ConfigValue) -> Option<&[ConfigValue]> {
  (value.spec_name() == Some(GROUP_NAME)).then(|| value.get("config")?.as_array()).flatten()
}
pub(crate) fn group_members_mut(value: &mut ConfigValue) -> Option<&mut Vec<ConfigValue>> {
  (value.spec_name() == Some(GROUP_NAME)).then(|| value.get_mut("config")?.as_array_mut()).flatten()
}
fn is_decl_disabled(d: &ConfigValue) -> bool {
  matches!(d.get("disabled"), Some(ConfigValue::Bool(true)))
}
fn group_items_checked(d: &ConfigValue) -> Result<&[ConfigValue], String> {
  match d.get("config") {
    Some(ConfigValue::Array(items)) => Ok(items.as_slice()),
    Some(other) => Err(format!("group config must be an array, got {}", other.kind())),
    None => Err("group config must be an array, got missing".to_owned()),
  }
}
fn group_items(d: &ConfigValue) -> &[ConfigValue] {
  d.get("config").and_then(ConfigValue::as_array).unwrap_or(&[])
}
fn normalize_service_alias(name: &str) -> &str {
  match name {
    "fs" => Fs::NAME,
    "logger" => LoggerService::NAME,
    "template" => TEMPLATE_SERVICE_NAME,
    "server" => SERVER_SERVICE_NAME,
    "http" => HTTP_SERVICE_NAME,
    "timer" => "std:timer",
    "env" => "std:env",
    "spec" => SPEC_SERVICE_NAME,
    _ => name,
  }
}
fn add_inject_meta<T: Send + Sync + 'static>(inj: Inject, optional: bool, name: String, meta: T) -> Inject {
  if optional { inj.optional_named_meta(name, meta) } else { inj.with_named_meta(name, meta) }
}
pub fn build_spec_spawner(components: ComponentMap) -> SpecSpawner {
  let env = SpecRuntimeEnv {
    components,
    global_realms: Arc::new(Mutex::new(HashMap::new())),
    wasm: WasmSpawnerState::new(None, None, Arc::new(HashMap::new())),
    group_path: Vec::new(),
    fiber_index: None,
    include: None,
  };
  Arc::new(move |parent_ctx, decl| spawn_decl_fiber(parent_ctx, decl, &env))
}
impl DiagnosticWarning {
  pub fn new(format: impl Into<String>, args: Vec<String>) -> Self {
    Self { format: format.into(), args }
  }
}
impl HostError {
  pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
    Self { code: code.into(), message: message.into(), location: None }
  }
}
impl ComponentMap {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn register(&self, spec: impl Into<String>, comp: CoreComponent) {
    lock(&self.entries).insert(spec.into(), comp);
  }
  pub fn get(&self, spec: &str) -> Option<CoreComponent> {
    lock(&self.entries).get(spec).cloned()
  }
  pub fn contains(&self, spec: &str) -> bool {
    lock(&self.entries).contains_key(spec)
  }
}
impl Drop for WatchGuard {
  fn drop(&mut self) {
    self.unsub.take().into_iter().for_each(|u| u());
    self.watcher.dispose();
    self.task.take().into_iter().for_each(|t| t.abort());
  }
}
impl fmt::Display for HostError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}: {}", self.code, self.message)
  }
}
impl std::error::Error for HostError {}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoadReconcileError {
  Yaml(Vec<YamlError>),
  EnvInterpolation(Vec<InterpolationIssue>),
  Host(HostError),
}
#[derive(Debug)]
pub enum IncludeError {
  UnsupportedExtension(String),
  Fs(FsError),
  LoadReconcile(LoadReconcileError),
  Host(HostError),
  Core(CoreError),
  Aggregate(AggregateError),
  NotFound(String),
  InvalidConfig(String),
  Conflict(String),
  Integrity(IntegrityError),
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GroupAction {
  Create { id: String, config: ConfigValue },
  Update { id: String, config: ConfigValue },
  Remove { id: String },
}
impl fmt::Display for LoadReconcileError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let (label, items): (&str, Vec<String>) = match self {
      Self::Yaml(e) => ("YAML", e.iter().map(ToString::to_string).collect()),
      Self::EnvInterpolation(i) => ("env interpolation", i.iter().map(|x| format!("{}: {}", fmt_path(&x.path), x.message)).collect()),
      Self::Host(e) => return write!(f, "host error: {e}"),
    };
    match items.as_slice() {
      [] => write!(f, "{label} error"),
      [one] => f.write_str(one),
      many => write!(f, "Found {} {label} errors:", many.len()).and_then(|()| many.iter().try_for_each(|item| write!(f, "\n  - {item}"))),
    }
  }
}
impl std::error::Error for LoadReconcileError {}
impl fmt::Display for IncludeError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::UnsupportedExtension(p) => write!(f, "unsupported config file extension: {p}"),
      Self::Fs(e) => write!(f, "fs error: {e}"),
      Self::LoadReconcile(e) => write!(f, "config load/reconcile error: {e}"),
      Self::Host(e) => write!(f, "host error: {e}"),
      Self::Core(e) => write!(f, "core error: {e}"),
      Self::Aggregate(e) => write!(f, "{e}"),
      Self::NotFound(p) => write!(f, "config file not found: {p}"),
      Self::InvalidConfig(m) => write!(f, "invalid config: {m}"),
      Self::Conflict(m) => write!(f, "config write conflict: {m}"),
      Self::Integrity(e) => write!(f, "integrity error: {e}"),
    }
  }
}
impl std::error::Error for IncludeError {}
macro_rules! impl_from {
  ($($src:ty => $dst:ident::$var:ident),+ $(,)?) => {
    $(impl From<$src> for $dst {
      fn from(err: $src) -> Self { Self::$var(err) }
    })+
  };
}
impl_from!(
  Vec<YamlError> => LoadReconcileError::Yaml,
  HostError => LoadReconcileError::Host,
  FsError => IncludeError::Fs,
  LoadReconcileError => IncludeError::LoadReconcile,
  HostError => IncludeError::Host,
  CoreError => IncludeError::Core,
  AggregateError => IncludeError::Aggregate,
  IntegrityError => IncludeError::Integrity,
);
type FiberIndex = Arc<Mutex<FxHashMap<String, Fiber>>>;
const GROUP_META_KEY: &str = "cordis.group";
const INCLUDE_STACK_KEY: &str = "cordis.include.stack";
pub type SpecSpawner = Arc<dyn Fn(&Context, ConfigValue) -> Result<Fiber, CoreError> + Send + Sync + 'static>;
#[derive(Clone)]
pub struct Group {
  ctx: Context,
  spawner: SpecSpawner,
  state: Arc<Mutex<GroupState>>,
  fiber_index: Option<FiberIndex>,
}
#[derive(Clone, Default)]
pub struct ComponentMap {
  entries: Arc<Mutex<HashMap<String, CoreComponent>>>,
}
#[derive(Clone)]
pub struct Spec {
  id: String,
  name: String,
  decl: Arc<Mutex<ConfigValue>>,
  fiber: Fiber,
  include: Option<Weak<IncludeState>>,
}
impl Service for Spec {
  const NAME: &'static str = SPEC_SERVICE_NAME;
  type Metadata = ();
}
impl Spec {
  fn new(id: String, name: String, decl: ConfigValue, fiber: Fiber, include: Option<Weak<IncludeState>>) -> Self {
    Self { id, name, decl: Arc::new(Mutex::new(decl)), fiber, include }
  }
  pub fn id(&self) -> &str {
    &self.id
  }
  pub fn name(&self) -> &str {
    &self.name
  }
  pub fn declaration(&self) -> ConfigValue {
    lock(&self.decl).clone()
  }
  pub fn config(&self) -> ConfigValue {
    lock(&self.decl).get("config").cloned().unwrap_or(ConfigValue::Null)
  }
  pub fn disabled(&self) -> bool {
    is_decl_disabled(&lock(&self.decl))
  }
  pub fn fiber(&self) -> &Fiber {
    &self.fiber
  }
  pub fn is_persistent(&self) -> bool {
    self.include.as_ref().and_then(Weak::upgrade).is_some()
  }
  fn set_declaration(&self, decl: ConfigValue) {
    *lock(&self.decl) = decl;
  }
  pub async fn commit_patch(&self, patch: ConfigValue) -> Result<(), IncludeError> {
    let Some(state) = self.include.as_ref().and_then(Weak::upgrade) else {
      return Err(IncludeError::InvalidConfig(format!("spec `{}` is not backed by an active Include instance", self.id)));
    };
    Include { state }.update(&self.id, patch, None, None).await
  }
  pub async fn commit_config(&self, config: ConfigValue) -> Result<(), IncludeError> {
    let mut obj = cordis_spec::ConfigObject::with_capacity(1);
    obj.insert("config".to_owned(), config);
    self.commit_patch(ConfigValue::Object(obj)).await
  }
  pub async fn commit_disable(&self, disabled: bool) -> Result<(), IncludeError> {
    let mut obj = cordis_spec::ConfigObject::with_capacity(1);
    obj.insert("disabled".to_owned(), ConfigValue::Bool(disabled));
    self.commit_patch(ConfigValue::Object(obj)).await
  }
  pub async fn update(&self, next_decl: ConfigValue) -> Result<(), CoreError> {
    self.fiber.update(Arc::new(next_decl)).await
  }
  pub async fn dispose(&self) -> Result<(), CoreError> {
    self.fiber.dispose().await
  }
}
#[derive(Clone)]
struct SpecRuntimeEnv {
  components: ComponentMap,
  global_realms: GlobalRealmMap,
  wasm: WasmSpawnerState,
  group_path: Vec<String>,
  fiber_index: Option<FiberIndex>,
  include: Option<Weak<IncludeState>>,
}
pub(super) type OverlayLayers = [Option<Vec<ConfigValue>>; 3];
pub(crate) struct PreloadedInclude {
  digest: Blake3Hash,
  base_digest: Blake3Hash,
  base_items: Vec<ConfigValue>,
  overlay_layers: OverlayLayers,
  overlay_digests: [Option<Blake3Hash>; 3],
  pub(crate) effective_tree: Vec<ConfigValue>,
}
impl PreloadedInclude {
  pub(crate) fn from_items(items: Vec<ConfigValue>) -> Self {
    Self { digest: Blake3Hash::ZERO, base_digest: Blake3Hash::ZERO, base_items: items.clone(), overlay_layers: OverlayLayers::default(), overlay_digests: [None, None, None], effective_tree: items }
  }
}
#[derive(Clone)]
pub struct Include {
  state: Arc<IncludeState>,
}
#[derive(Default)]
struct GroupState {
  config: Vec<ConfigValue>,
  config_index: FxHashMap<String, usize>,
  children: FxHashMap<String, Fiber>,
  disposed: bool,
}
struct WatchGuard {
  watcher: Arc<Watcher>,
  unsub: Option<Box<dyn FnOnce() + Send>>,
  task: Option<tokio::task::JoinHandle<()>>,
}
struct IncludeInner {
  group: Group,
  components: ComponentMap,
  wasm: WasmSpawnerState,
  base_items: Vec<ConfigValue>,
  base_digest: Option<Blake3Hash>,
  overlay_layers: OverlayLayers,
  overlay_digests: [Option<Blake3Hash>; 3],
  effective_tree: Vec<ConfigValue>,
  programmatic_patches: Vec<PatchOptions>,
  patches_dirty: bool,
  env: Arc<HashMap<String, String>>,
  env_prefix: Option<String>,
  env_separator: String,
  cli_overrides: Vec<(String, String)>,
  env_dirty: bool,
  revision: u64,
  cached_digest: Option<Blake3Hash>,
  ledger: IntegrityLedger,
  watch: Option<WatchGuard>,
  disposed: bool,
}
struct IncludeState {
  fs: Fs,
  url: Url,
  overlay_urls: [Option<Url>; 3],
  dirty_read: AtomicBool,
  watch_notify: Arc<tokio::sync::Notify>,
  reload_tx: tokio::sync::watch::Sender<u64>,
  flush_lock: tokio::sync::Mutex<()>,
  fiber_index: FiberIndex,
  oci_materializer: Option<OciMaterializer>,
  inner: Mutex<IncludeInner>,
}
impl GroupState {
  fn rebuild_config_index(&mut self) {
    self.config_index.clear();
    self.config_index.reserve(self.config.len());
    self.config.iter().enumerate().filter_map(|(i, d)| d.spec_id().map(|id| (id.to_owned(), i))).for_each(|(k, v)| _ = self.config_index.insert(k, v));
  }
  fn upsert_cfg(&mut self, id: &str, cfg: &ConfigValue) {
    if let Some(&idx) = self.config_index.get(id) {
      self.config[idx] = cfg.clone();
    } else {
      _ = (self.config_index.insert(id.to_owned(), self.config.len()), self.config.push(cfg.clone()));
    }
  }
}
impl Group {
  pub fn new(ctx: Context, spawner: SpecSpawner) -> Self {
    Self { ctx, spawner, state: Arc::new(Mutex::new(GroupState::default())), fiber_index: None }
  }
  fn with_fiber_index(ctx: Context, spawner: SpecSpawner, fiber_index: FiberIndex) -> Self {
    Self { ctx, spawner, state: Arc::new(Mutex::new(GroupState::default())), fiber_index: Some(fiber_index) }
  }
  fn index_insert(&self, id: &str, fiber: &Fiber) {
    if let Some(ref idx) = self.fiber_index {
      lock(idx).insert(id.to_owned(), fiber.clone());
      let (idx_c, id_owned, fid) = (Arc::clone(idx), id.to_owned(), fiber.id());
      fiber.signal().on_abort(move || {
        let mut map = lock(&idx_c);
        if map.get(&id_owned).is_some_and(|cur| cur.id() == fid) {
          map.remove(&id_owned);
        }
      });
    }
  }
  fn index_remove_if_match(&self, id: &str, fiber: &Fiber) {
    if let Some(ref idx) = self.fiber_index {
      let mut map = lock(idx);
      if map.get(id).is_some_and(|cur| cur.id() == fiber.id()) {
        map.remove(id);
      }
    }
  }
  pub fn child(&self, id: &str) -> Option<Fiber> {
    lock(&self.state).children.get(id).cloned()
  }
  pub fn children(&self) -> Vec<(String, Fiber)> {
    let st = lock(&self.state);
    st.config.iter().filter_map(ConfigValue::spec_id).filter_map(|id| st.children.get(id).map(|f| (id.to_owned(), f.clone()))).collect()
  }
  fn config_snapshot(&self) -> Vec<ConfigValue> {
    lock(&self.state).config.clone()
  }
  fn dispose_fibers_bg(&self, fibers: Vec<Fiber>) {
    fibers.into_iter().for_each(|f| self.ctx.spawn(Box::pin(async move { _ = f.dispose().await })));
  }
  pub fn component(spawner: SpecSpawner) -> CoreComponent {
    Self::component_inner(spawner, None)
  }
  fn component_with_index(spawner: SpecSpawner, fiber_index: FiberIndex) -> CoreComponent {
    Self::component_inner(spawner, Some(fiber_index))
  }
  fn component_inner(spawner: SpecSpawner, fiber_index: Option<FiberIndex>) -> CoreComponent {
    CoreComponent::with_config::<Vec<ConfigValue>, _>(move |ctx, init| {
      let group = match &fiber_index {
        Some(idx) => Group::with_fiber_index(ctx.clone(), Arc::clone(&spawner), Arc::clone(idx)),
        None => Group::new(ctx.clone(), Arc::clone(&spawner)),
      };
      group.reconcile((*init).clone())?;
      let ug = group.clone();
      let _sub = ctx.fiber().on_update(move |next_cfg, _| {
        let ug = ug.clone();
        Box::pin(async move {
          let list = next_cfg.downcast::<Vec<ConfigValue>>().map_err(|_| CoreError::custom("group update config type mismatch"))?;
          ug.reconcile((*list).clone()).map(|_| ())
        })
      })?;
      Ok(EffectOutput::async_disposer(move || Box::pin(async move { (group.dispose().await, Ok(())).1 })))
    })
    .with_name("@cordisjs/group")
  }
  pub fn reconcile(&self, next: Vec<ConfigValue>) -> Result<Vec<GroupAction>, CoreError> {
    ensure_valid(&next)?;
    let actions = {
      let st = lock(&self.state);
      let false = (st.disposed || st.config == next) else { return Ok(Vec::new()) };
      diff_group(&st.config, &next)
    };
    self.apply_actions(&actions, Some(next))?;
    Ok(actions)
  }
  pub async fn dispose(&self) {
    let drained: Vec<(String, Fiber)> = {
      let mut st = lock(&self.state);
      let false = st.disposed else { return };
      _ = (st.disposed = true, st.config.clear(), st.config_index.clear());
      st.children.drain().collect()
    };
    if let Some(ref idx) = self.fiber_index {
      let mut map = lock(idx);
      for (id, f) in &drained {
        if map.get(id).is_some_and(|cur| cur.id() == f.id()) {
          map.remove(id);
        }
      }
    }
    let fibers: Vec<Fiber> = drained.into_iter().map(|(_, f)| f).collect();
    fibers.iter().for_each(Fiber::begin_dispose);
    _ = join_all(fibers.into_iter().map(|f| async move { _ = f.dispose().await })).await;
  }
  pub fn apply_actions(&self, actions: &[GroupAction], next_config: Option<Vec<ConfigValue>>) -> Result<(), CoreError> {
    let (track_config, mut removed_fibers) = (next_config.is_none(), Vec::new());
    {
      let mut st = lock(&self.state);
      let false = st.disposed else { return Ok(()) };
      let mut removed_slots = HashSet::new();
      for action in actions {
        if let GroupAction::Remove { id } = action {
          if let Some(f) = st.children.remove(id) {
            self.index_remove_if_match(id, &f);
            f.begin_dispose();
            removed_fibers.push(f);
          }
          removed_slots.extend(st.config_index.remove(id));
        }
      }
      (!removed_slots.is_empty()).then(|| {
        let mut i = 0;
        _ = (st.config.retain(|_| (!removed_slots.contains(&i), i += 1).0), st.rebuild_config_index());
      });
    }
    self.dispose_fibers_bg(removed_fibers);
    let create_count = actions.iter().filter(|a| matches!(a, GroupAction::Create { .. })).count();
    let mut spawned = Vec::with_capacity(create_count);
    if create_count > 0 {
      let child_ctx = self.ctx.extend_with(GROUP_META_KEY, self.clone());
      for config in actions.iter().filter_map(|a| if let GroupAction::Create { config, .. } = a { Some(config) } else { None }) {
        match (self.spawner)(&child_ctx, config.clone()) {
          Ok(f) => spawned.push(f),
          Err(err) => return (self.dispose_fibers_bg(spawned), Err(err)).1,
        }
      }
    }
    let (mut to_dispose, mut to_update) = (Vec::new(), Vec::new());
    {
      let mut st = lock(&self.state);
      let false = st.disposed else { return (drop(st), self.dispose_fibers_bg(spawned), Ok(())).2 };
      let mut spawned_iter = spawned.into_iter();
      for action in actions {
        match action {
          GroupAction::Remove { .. } => {}
          GroupAction::Update { id, config } => {
            track_config.then(|| st.upsert_cfg(id, config));
            to_update.extend(st.children.get(id).cloned().map(|f| (f, config.clone())));
          }
          GroupAction::Create { id, config } => {
            let Some(f) = spawned_iter.next() else { return Err(CoreError::custom("missing pre-spawned fiber for GroupAction::Create")) };
            if let Some(old) = st.children.remove(id) {
              self.index_remove_if_match(id, &old);
              old.begin_dispose();
              to_dispose.push(old);
            }
            self.index_insert(id, &f);
            st.children.insert(id.clone(), f);
            track_config.then(|| st.upsert_cfg(id, config));
          }
        }
      }
      next_config.map(|next| (st.config = next, st.rebuild_config_index()));
    }
    self.dispose_fibers_bg(to_dispose);
    to_update.into_iter().for_each(|(f, cfg)| self.ctx.spawn(Box::pin(async move { _ = f.update(Arc::new(cfg)).await })));
    Ok(())
  }
  pub async fn settle(&self) -> Result<(), AggregateError> {
    let (mut errors, mut seen) = (Vec::new(), HashSet::new());
    loop {
      self.ctx.flush().await;
      let fibers: Vec<Fiber> = lock(&self.state).children.values().cloned().collect();
      let mut progressed = false;
      for f in fibers {
        if seen.insert(f.id()) {
          progressed = true;
          f.await_active().await.err().into_iter().for_each(|e| errors.push(e.to_string()));
        }
      }
      let true = progressed else { break };
    }
    self.ctx.flush().await;
    if errors.is_empty() { Ok(()) } else { Err(AggregateError::new("group/settle", errors)) }
  }
}
type GlobalRealmMap = Arc<Mutex<HashMap<(String, String), RealmId>>>;
#[doc(hidden)]
pub fn merge_component_inject(comp: &Inject, decl: Inject) -> Inject {
  if decl.is_empty() {
    comp.clone()
  } else {
    let extra = comp.filter_keys(|k| !decl.contains(k));
    decl.merge(&extra)
  }
}
impl Default for IncludeConfig {
  fn default() -> Self {
    Self {
      path: String::new(),
      mode: None,
      initial: None,
      patches: vec![],
      watch: false,
      env: None,
      env_prefix: None,
      env_separator: DEFAULT_ENV_SEPARATOR.to_owned(),
      cli_overrides: vec![],
      wasm_manifests: HashMap::new(),
      wasm_inject: vec![],
    }
  }
}

mod loader;
use loader::PrevalidatedWasmMap;
mod spawn;
pub(crate) use spawn::parse_decl_intercepts;
use spawn::{composite_digest, diff_group, ensure_valid, fmt_path, prevalidate_wasm_actions_async, resolve_effective_tree, spawn_decl_fiber, validate_and_diff};

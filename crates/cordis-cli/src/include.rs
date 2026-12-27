#[cfg(feature = "template")]
use crate::wasm_host::parse_template_intercept;
use crate::{
  DEFAULT_ENV_SEPARATOR, GROUP_NAME, MAX_CONFIG_FILE_BYTES,
  config::{InterpolationIssue, SourceLocation, builtin_service_feature},
  ensure,
  wasm_host::{WasmPluginTable, WasmSpawnerState, parse_fs_intercept, parse_logger_intercept},
  yaml::{PatchOptions, YamlError, apply_patches, overlay_layers_to_patches, parse_overlay_yaml, resolve_overlay_paths},
};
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
use std::{
  any::Any,
  collections::{HashMap, HashSet},
  fmt,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
  },
};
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

pub fn group_members(value: &ConfigValue) -> Option<&[ConfigValue]> {
  (value.spec_name() == Some(GROUP_NAME)).then(|| value.get("config")?.as_array()).flatten()
}
pub(crate) fn group_members_mut(value: &mut ConfigValue) -> Option<&mut Vec<ConfigValue>> {
  (value.spec_name() == Some(GROUP_NAME)).then(|| value.get_mut("config")?.as_array_mut()).flatten()
}
fn decl_id(decl: &ConfigValue) -> Option<&str> {
  decl.get("id").and_then(ConfigValue::as_str)
}
fn is_decl_disabled(d: &ConfigValue) -> bool {
  matches!(d.get("disabled"), Some(ConfigValue::Bool(true)))
}
fn extract_group_items_slice(d: &ConfigValue) -> &[ConfigValue] {
  d.get("config").and_then(ConfigValue::as_array).unwrap_or(&[])
}
fn normalize_service_alias(name: &str) -> &str {
  match name {
    "template" => TEMPLATE_SERVICE_NAME,
    "logger" => LoggerService::NAME,
    _ => name,
  }
}
fn add_inject_meta<T: Send + Sync + 'static>(inj: Inject, optional: bool, name: String, meta: T) -> Inject {
  if optional { inj.optional_named_meta(name, meta) } else { inj.with_named_meta(name, meta) }
}
pub fn build_spec_spawner(components: ComponentMap) -> SpecSpawner {
  build_spec_spawner_from_env(SpecRuntimeEnv {
    components,
    global_realms: Arc::new(Mutex::new(HashMap::new())),
    wasm: WasmSpawnerState::new(None, None, Arc::new(HashMap::new())),
    group_path: Vec::new(),
  })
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

impl std::fmt::Display for HostError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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
  Integrity(IntegrityError),
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GroupAction {
  Create { id: String, config: ConfigValue },
  Update { id: String, config: ConfigValue },
  Remove { id: String },
}

impl std::fmt::Display for LoadReconcileError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    let (label, items): (&str, Vec<String>) = match self {
      Self::Yaml(e) => ("YAML", e.iter().map(ToString::to_string).collect()),
      Self::EnvInterpolation(i) => ("env interpolation", i.iter().map(|x| format!("{}: {}", fmt_path(&x.path), x.message)).collect()),
      Self::Host(e) => return write!(f, "host error: {e}"),
    };
    match items.as_slice() {
      [] => write!(f, "{label} error"),
      [one] => f.write_str(one),
      many => {
        write!(f, "Found {} {label} errors:", many.len())?;
        many.iter().try_for_each(|item| write!(f, "\n  - {item}"))
      }
    }
  }
}
impl std::error::Error for LoadReconcileError {}
impl std::fmt::Display for IncludeError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::UnsupportedExtension(p) => write!(f, "unsupported config file extension: {p}"),
      Self::Fs(e) => write!(f, "fs error: {e}"),
      Self::LoadReconcile(e) => write!(f, "config load/reconcile error: {e}"),
      Self::Host(e) => write!(f, "host error: {e}"),
      Self::Core(e) => write!(f, "core error: {e}"),
      Self::Aggregate(e) => write!(f, "{e}"),
      Self::NotFound(p) => write!(f, "config file not found: {p}"),
      Self::InvalidConfig(m) => write!(f, "invalid config: {m}"),
      Self::Integrity(e) => write!(f, "integrity error: {e}"),
    }
  }
}
impl std::error::Error for IncludeError {}
impl From<Vec<YamlError>> for LoadReconcileError {
  fn from(err: Vec<YamlError>) -> Self {
    Self::Yaml(err)
  }
}
impl From<HostError> for LoadReconcileError {
  fn from(err: HostError) -> Self {
    Self::Host(err)
  }
}
impl From<FsError> for IncludeError {
  fn from(err: FsError) -> Self {
    Self::Fs(err)
  }
}
impl From<LoadReconcileError> for IncludeError {
  fn from(err: LoadReconcileError) -> Self {
    Self::LoadReconcile(err)
  }
}
impl From<HostError> for IncludeError {
  fn from(err: HostError) -> Self {
    Self::Host(err)
  }
}
impl From<CoreError> for IncludeError {
  fn from(err: CoreError) -> Self {
    Self::Core(err)
  }
}
impl From<AggregateError> for IncludeError {
  fn from(err: AggregateError) -> Self {
    Self::Aggregate(err)
  }
}
impl From<IntegrityError> for IncludeError {
  fn from(err: IntegrityError) -> Self {
    Self::Integrity(err)
  }
}
const GROUP_META_KEY: &str = "cordis.group";
pub type SpecSpawner = Arc<dyn Fn(&Context, ConfigValue) -> Result<Fiber, CoreError> + Send + Sync + 'static>;

#[derive(Clone)]
pub struct Group {
  ctx: Context,
  spawner: SpecSpawner,
  state: Arc<Mutex<GroupState>>,
}
#[derive(Clone, Default)]
pub struct ComponentMap {
  entries: Arc<Mutex<HashMap<String, CoreComponent>>>,
}
#[derive(Clone)]
struct SpecRuntimeEnv {
  components: ComponentMap,
  global_realms: GlobalRealmMap,
  wasm: WasmSpawnerState,
  group_path: Vec<String>,
}
struct StagedReconcile {
  effective_tree: Vec<ConfigValue>,
  actions: Vec<GroupAction>,
}
pub(crate) struct PreloadedInclude {
  digest: Blake3Hash,
  pub(crate) effective_tree: Vec<ConfigValue>,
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
  inner: Mutex<IncludeInner>,
}

impl GroupState {
  fn rebuild_config_index(&mut self) {
    self.config_index.clear();
    self.config_index.reserve(self.config.len());
    for (i, d) in self.config.iter().enumerate() {
      if let Some(id) = decl_id(d) {
        self.config_index.insert(id.to_owned(), i);
      }
    }
  }
  fn upsert_cfg(&mut self, id: &str, cfg: &ConfigValue) {
    if let Some(&idx) = self.config_index.get(id) {
      self.config[idx] = cfg.clone();
    } else {
      self.config_index.insert(id.to_owned(), self.config.len());
      self.config.push(cfg.clone());
    }
  }
  fn compact_removed(&mut self, removed_slots: &HashSet<usize>) {
    let mut i = 0;
    self.config.retain(|_| {
      let keep = !removed_slots.contains(&i);
      i += 1;
      keep
    });
    self.rebuild_config_index();
  }
}
impl Group {
  pub fn new(ctx: Context, spawner: SpecSpawner) -> Self {
    Self { ctx, spawner, state: Arc::new(Mutex::new(GroupState::default())) }
  }
  pub fn child(&self, id: &str) -> Option<Fiber> {
    lock(&self.state).children.get(id).cloned()
  }
  pub fn children(&self) -> Vec<(String, Fiber)> {
    let st = lock(&self.state);
    st.config.iter().filter_map(decl_id).filter_map(|id| st.children.get(id).map(|f| (id.to_owned(), f.clone()))).collect()
  }
  fn dispose_fibers_bg(&self, fibers: Vec<Fiber>) {
    fibers.into_iter().for_each(|f| self.ctx.spawn(Box::pin(async move { _ = f.dispose().await })));
  }

  pub fn component(spawner: SpecSpawner) -> CoreComponent {
    CoreComponent::with_config::<Vec<ConfigValue>, _>(move |ctx, init| {
      let group = Group::new(ctx.clone(), Arc::clone(&spawner));
      group.reconcile((*init).clone())?;
      let ug = group.clone();
      let _sub = ctx.fiber().on_update(move |next_cfg, _| {
        let ug = ug.clone();
        Box::pin(async move {
          let list = next_cfg.downcast::<Vec<ConfigValue>>().map_err(|_| CoreError::custom("group update config type mismatch"))?;
          ug.reconcile((*list).clone()).map(|_| ())
        })
      })?;
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          group.dispose().await;
          Ok(())
        })
      }))
    })
    .with_name("@cordisjs/group")
  }
  pub fn reconcile(&self, next: Vec<ConfigValue>) -> Result<Vec<GroupAction>, CoreError> {
    ensure_valid(&next)?;
    let actions = {
      let st = lock(&self.state);
      if st.disposed || st.config == next {
        return Ok(Vec::new());
      }
      diff_group(&st.config, &next)
    };
    self.apply_actions(&actions, Some(next))?;
    Ok(actions)
  }
  pub async fn dispose(&self) {
    let fibers: Vec<Fiber> = {
      let mut st = lock(&self.state);
      if st.disposed {
        return;
      }
      st.disposed = true;
      st.config.clear();
      st.config_index.clear();
      st.children.drain().map(|(_, f)| f).collect()
    };
    fibers.iter().for_each(Fiber::begin_dispose);
    let _ = join_all(fibers.into_iter().map(|f| async move { _ = f.dispose().await })).await;
  }
  pub fn apply_actions(&self, actions: &[GroupAction], next_config: Option<Vec<ConfigValue>>) -> Result<(), CoreError> {
    let (track_config, mut removed_fibers) = (next_config.is_none(), Vec::new());
    {
      let mut st = lock(&self.state);
      if st.disposed {
        return Ok(());
      }
      let mut removed_slots = HashSet::new();
      for action in actions {
        if let GroupAction::Remove { id } = action {
          if let Some(f) = st.children.remove(id) {
            f.begin_dispose();
            removed_fibers.push(f);
          }
          if track_config {
            removed_slots.extend(st.config_index.remove(id));
          }
        }
      }
      if track_config && !removed_slots.is_empty() {
        st.compact_removed(&removed_slots);
      }
    }
    self.dispose_fibers_bg(removed_fibers);
    let create_count = actions.iter().filter(|a| matches!(a, GroupAction::Create { .. })).count();
    let mut spawned = Vec::with_capacity(create_count);
    if create_count > 0 {
      let child_ctx = self.ctx.extend_with(GROUP_META_KEY, self.clone());
      for config in actions.iter().filter_map(|a| match a {
        GroupAction::Create { config, .. } => Some(config),
        _ => None,
      }) {
        match (self.spawner)(&child_ctx, config.clone()) {
          Ok(f) => spawned.push(f),
          Err(err) => {
            self.dispose_fibers_bg(spawned);
            return Err(err);
          }
        }
      }
    }
    let (mut to_dispose, mut to_update) = (Vec::new(), Vec::new());
    {
      let mut st = lock(&self.state);
      if st.disposed {
        drop(st);
        self.dispose_fibers_bg(spawned);
        return Ok(());
      }
      let mut spawned_iter = spawned.into_iter();
      for action in actions {
        match action {
          GroupAction::Remove { .. } => {}
          GroupAction::Update { id, config } => {
            if track_config {
              st.upsert_cfg(id, config);
            }
            to_update.extend(st.children.get(id).cloned().map(|f| (f, config.clone())));
          }
          GroupAction::Create { id, config } => {
            let Some(f) = spawned_iter.next() else { return Err(CoreError::custom("missing pre-spawned fiber for GroupAction::Create")) };
            if let Some(old) = st.children.remove(id) {
              old.begin_dispose();
              to_dispose.push(old);
            }
            st.children.insert(id.clone(), f);
            if track_config {
              st.upsert_cfg(id, config);
            }
          }
        }
      }
      if let Some(next) = next_config {
        st.config = next;
        st.rebuild_config_index();
      }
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
          if let Err(err) = f.await_active().await {
            errors.push(err.to_string());
          }
        }
      }
      if !progressed {
        break;
      }
    }
    self.ctx.flush().await;
    if errors.is_empty() { Ok(()) } else { Err(AggregateError::new("group/settle", errors)) }
  }
}
type GlobalRealmMap = Arc<Mutex<HashMap<(String, String), RealmId>>>;
#[doc(hidden)]
pub fn merge_component_inject(comp: &Inject, decl: Inject) -> Inject {
  if decl.names().is_empty() { comp.clone() } else { comp.names().into_iter().fold(decl, |m, n| if m.contains(&n) { m } else { m.with_name(n) }) }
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
type PrevalidatedWasmMap = HashMap<(Vec<String>, Option<String>, String), (std::path::PathBuf, cordis_package_wasm::WasmPluginManifest)>;
impl IncludeInner {
  fn commit_prepared(&mut self, revision: u64, prepared: PrevalidatedWasmMap, staged: StagedReconcile, url: &str, digest: Option<Blake3Hash>) -> Result<u64, IncludeError> {
    let target_rev = revision.wrapping_add(1);
    let prev_active_rev = self.wasm.active_revision.swap(target_rev, Ordering::AcqRel);
    let mut inserted_keys = Vec::with_capacity(prepared.len());
    {
      let mut pre = lock(&self.wasm.prevalidated);
      pre.retain(|_, (rev, _, _)| *rev == target_rev);
      for (k, (p, m)) in prepared {
        inserted_keys.push(k.clone());
        pre.insert(k, (target_rev, p, m));
      }
    }
    if let Err(err) = self.group.apply_actions(&staged.actions, Some(staged.effective_tree.clone())).map_err(IncludeError::from) {
      self.wasm.active_revision.store(prev_active_rev, Ordering::Release);
      let mut pre = lock(&self.wasm.prevalidated);
      inserted_keys.into_iter().for_each(|k| {
        if pre.get(&k).is_some_and(|(rev, _, _)| *rev == target_rev) {
          _ = pre.remove(&k);
        }
      });
      return Err(err);
    }
    (self.effective_tree, self.revision) = (staged.effective_tree, self.revision.wrapping_add(1));
    if let Some(d) = digest {
      (self.cached_digest, self.env_dirty, self.patches_dirty) = (Some(d), false, false);
      let _ = self.ledger.append_postcard("include.read", &(url, d));
    }
    Ok(self.revision)
  }
}
impl Include {
  pub async fn start(ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap) -> Result<Self, IncludeError> {
    Self::start_internal(ctx, fs, config, components, None, None, HashMap::new()).await
  }
  pub async fn start_with_wasm_loader(ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: cordis_package_wasm::WasmPluginLoader) -> Result<Self, IncludeError> {
    Self::start_internal(ctx, fs, config, components, Some(wasm_loader), None, HashMap::new()).await
  }
  fn parse_config_sources(url: &str, content: &str, ov_texts: Vec<(usize, String, String)>) -> Result<(Vec<ConfigValue>, Vec<Vec<ConfigValue>>), IncludeError> {
    let base = crate::yaml::parse_top_level_array(url, content).map_err(LoadReconcileError::Yaml)?;
    let layers = ov_texts.into_iter().map(|(_, p, t)| parse_overlay_yaml(&p, &t).map_err(|e| IncludeError::from(LoadReconcileError::Yaml(e)))).collect::<Result<Vec<_>, _>>()?;
    Ok((base, layers))
  }
  pub(crate) async fn start_with_wasm_loader_and_preloaded(
    ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: cordis_package_wasm::WasmPluginLoader, preloaded: PreloadedInclude,
    verified_boot: HashMap<std::path::PathBuf, cordis_package_wasm::VerifiedWasmBundle>,
  ) -> Result<Self, IncludeError> {
    Self::start_internal(ctx, fs, config, components, Some(wasm_loader), Some(preloaded), verified_boot).await
  }

  pub(crate) async fn preload_config(fs: &Fs, config: &IncludeConfig) -> Result<PreloadedInclude, IncludeError> {
    let (url, overlay_urls) = Self::resolve_config_urls(fs, config.path.as_str(), config.mode.as_deref())?;
    let (content, ov_texts, digest) = Self::read_config_sources(fs, &url, &overlay_urls).await?;
    let (base_items, overlay_layers) = Self::parse_config_sources(url.as_str(), &content, ov_texts)?;
    let fallback_env;
    let env: &HashMap<String, String> = match config.env.as_deref() {
      Some(e) => e,
      None => {
        fallback_env = std::env::vars().collect();
        &fallback_env
      }
    };
    let env_separator = if config.env_separator.is_empty() { DEFAULT_ENV_SEPARATOR } else { config.env_separator.as_str() };
    let effective_tree = resolve_effective_tree(&base_items, &overlay_layers, &config.patches, env, config.env_prefix.as_deref(), env_separator, &config.cli_overrides)?;
    Ok(PreloadedInclude { digest, effective_tree })
  }
  pub(crate) fn clear_verified_boot_cache(&self) {
    lock(&lock(&self.state.inner).wasm.verified_boot).clear();
  }
  fn resolve_config_urls(fs: &Fs, path: &str, mode: Option<&str>) -> Result<(Url, [Option<Url>; 3]), IncludeError> {
    let url = fs.resolve(PathInput::from(path))?;
    let p = url.path();
    ensure(p.ends_with(".yml") || p.ends_with(".yaml") || p.ends_with(".json"), || IncludeError::UnsupportedExtension(p.to_owned()))?;
    let overlay_urls = resolve_overlay_paths(p, mode).map_err(|e| IncludeError::InvalidConfig(e.to_string()))?.map(|o| {
      o.map(|ov| {
        let mut u = url.clone();
        u.set_path(&ov);
        u
      })
    });
    Ok((url, overlay_urls))
  }
  async fn read_bounded_config_text(fs: &Fs, url: &Url) -> Result<String, IncludeError> {
    use futures_util::StreamExt;
    const MAX_CONFIG_BYTES: usize = MAX_CONFIG_FILE_BYTES;
    let mut stream = fs.file(PathInput::from(url.clone()))?.stream()?;
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
      let bytes = chunk?;
      let next_len = buf.len().saturating_add(bytes.len());
      ensure(!(next_len > MAX_CONFIG_BYTES), || IncludeError::InvalidConfig(format!("config file `{url}` exceeding maximum allowed size of {MAX_CONFIG_BYTES} bytes")))?;
      buf.extend_from_slice(&bytes);
    }
    String::from_utf8(buf).map_err(|e| IncludeError::InvalidConfig(format!("config file `{url}` is not valid UTF-8: {e}")))
  }
  async fn read_config_sources(fs: &Fs, url: &Url, overlay_urls: &[Option<Url>; 3]) -> Result<(String, Vec<(usize, String, String)>, Blake3Hash), IncludeError> {
    let content = Self::read_bounded_config_text(fs, url).await?;
    let (mut ov_texts, mut ov_digests) = (Vec::new(), [None; 3]);
    for (i, u) in overlay_urls.iter().enumerate() {
      let Some(ov_url) = u else { continue };
      match Self::read_bounded_config_text(fs, ov_url).await {
        Ok(t) => {
          ov_digests[i] = Some(blake3_hash(t.as_bytes()));
          ov_texts.push((i, ov_url.as_str().to_owned(), t));
        }
        Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => {}
        Err(e) => return Err(e),
      }
    }
    let digest = composite_digest(blake3_hash(content.as_bytes()), &ov_digests);
    Ok((content, ov_texts, digest))
  }
  async fn start_internal(
    ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: Option<cordis_package_wasm::WasmPluginLoader>, preloaded: Option<PreloadedInclude>,
    verified_boot: HashMap<std::path::PathBuf, cordis_package_wasm::VerifiedWasmBundle>,
  ) -> Result<Self, IncludeError> {
    let (url, overlay_urls) = Self::resolve_config_urls(&fs, config.path.as_str(), config.mode.as_deref())?;
    let global_realms: GlobalRealmMap = Arc::new(Mutex::new(HashMap::new()));
    let (wasm, spawner) = {
      let base_dir = url.to_file_path().ok().and_then(|p| p.parent().map(std::path::Path::to_path_buf));
      let loader = match (wasm_loader, base_dir.as_ref()) {
        (Some(l), Some(d)) if l.module_root().is_none() => Some(l.with_module_root(d.clone())),
        (l, _) => l,
      };
      let wasm = WasmSpawnerState::new(loader, base_dir, Arc::new(config.wasm_manifests)).with_boot_state(config.wasm_inject, verified_boot);
      let env = SpecRuntimeEnv { components: components.clone(), global_realms, wasm: wasm.clone(), group_path: Vec::new() };
      (wasm, build_spec_spawner_from_env(env))
    };
    let env = config.env.unwrap_or_else(|| Arc::new(std::env::vars().collect()));
    let env_separator = if config.env_separator.is_empty() { DEFAULT_ENV_SEPARATOR.to_owned() } else { config.env_separator };
    let (reload_tx, _) = tokio::sync::watch::channel(0u64);
    let inner = IncludeInner {
      group: Group::new(ctx, spawner),
      components,
      wasm,
      effective_tree: vec![],
      programmatic_patches: config.patches,
      patches_dirty: false,
      env,
      env_prefix: config.env_prefix,
      env_separator,
      cli_overrides: config.cli_overrides,
      env_dirty: false,
      revision: 0,
      cached_digest: None,
      ledger: IntegrityLedger::new(),
      watch: None,
      disposed: false,
    };
    let include = Self {
      state: Arc::new(IncludeState {
        fs,
        url,
        overlay_urls,
        dirty_read: AtomicBool::new(false),
        watch_notify: Arc::new(tokio::sync::Notify::new()),
        reload_tx,
        flush_lock: tokio::sync::Mutex::new(()),
        inner: Mutex::new(inner),
      }),
    };
    if config.watch {
      include.setup_watch().await?;
    }
    let init_res = if let Some(pre) = preloaded { include.apply_preloaded(pre).await } else { include.read_or_initial(config.initial).await };
    if let Err(err) = init_res {
      let _ = include.dispose().await;
      return Err(err);
    }
    Ok(include)
  }
  async fn finish_reconcile(&self, revision: u64, staged: StagedReconcile, components: ComponentMap, wasm: WasmSpawnerState, digest: Option<Blake3Hash>) -> Result<bool, IncludeError> {
    let st = &self.state;
    let prepared = prevalidate_wasm_actions_async(staged.actions.clone(), wasm, components).await?;
    let mut inner = lock(&st.inner);
    if inner.disposed {
      return Ok(true);
    }
    if inner.revision != revision {
      return Ok(false);
    }
    let rev = inner.commit_prepared(revision, prepared, staged, st.url.as_str(), digest)?;
    drop(inner);
    let _ = st.reload_tx.send(rev);
    Ok(true)
  }
  async fn reconcile_items_async(&self, base_items: &[ConfigValue], overlay_layers: &[Vec<ConfigValue>], digest: Option<Blake3Hash>) -> Result<(), IncludeError> {
    const MAX_RECONCILE_RETRIES: usize = 16;
    for _ in 0..MAX_RECONCILE_RETRIES {
      let (revision, staged, components, wasm_ctx) = {
        let i = lock(&self.state.inner);
        if i.disposed {
          return Ok(());
        }
        let next = resolve_effective_tree(base_items, overlay_layers, &i.programmatic_patches, i.env.as_ref(), i.env_prefix.as_deref(), &i.env_separator, &i.cli_overrides)?;
        (i.revision, validate_and_diff(&i.effective_tree, next, &i.components)?, i.components.clone(), i.wasm.clone())
      };
      if self.finish_reconcile(revision, staged, components, wasm_ctx, digest).await? {
        return Ok(());
      }
    }
    Err(IncludeError::InvalidConfig(format!("reconcile exceeded {MAX_RECONCILE_RETRIES} concurrent revision retries")))
  }
  async fn read_or_initial(&self, initial: Option<Vec<ConfigValue>>) -> Result<(), IncludeError> {
    match self.read_and_reconcile().await {
      Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => match initial {
        Some(decls) => self.reconcile_items_async(&decls, &[], None).await,
        None => Err(IncludeError::NotFound(self.state.url.as_str().to_owned())),
      },
      res => res,
    }
  }
  async fn apply_preloaded(&self, pre: PreloadedInclude) -> Result<(), IncludeError> {
    let (revision, components, wasm) = {
      let i = lock(&self.state.inner);
      (i.revision, i.components.clone(), i.wasm.clone())
    };
    self.finish_reconcile(revision, validate_and_diff(&[], pre.effective_tree, &components)?, components, wasm, Some(pre.digest)).await.map(|_| ())
  }
  async fn read_and_reconcile(&self) -> Result<(), IncludeError> {
    let st = &self.state;
    let (content, ov_texts, digest) = Self::read_config_sources(&st.fs, &st.url, &st.overlay_urls).await?;
    {
      let i = lock(&st.inner);
      if i.disposed || (!i.env_dirty && !i.patches_dirty && i.cached_digest == Some(digest)) {
        return Ok(());
      }
    }
    let (base_items, overlay_layers) = Self::parse_config_sources(st.url.as_str(), &content, ov_texts)?;
    self.reconcile_items_async(&base_items, &overlay_layers, Some(digest)).await
  }
  async fn setup_watch(&self) -> Result<(), IncludeError> {
    let st = &self.state;
    let names: HashSet<String> = self.watched_urls().into_iter().filter_map(|u| u.path().rsplit('/').next().filter(|s| !s.is_empty()).map(str::to_owned)).collect();
    let dir = st.url.join("./").unwrap_or_else(|_| st.url.clone());
    let filter = WatchFilter::Predicate(Arc::new(move |rel, d| !d && names.contains(rel)));
    let watcher = st.fs.watch_async_with(PathInput::from(dir), WatchOptions { filter: Some(filter), debounce_ms: Some(25) }).await?;
    let weak = Arc::downgrade(&self.state);
    let unsub = watcher.on_event(move |_| {
      if let Some(s) = weak.upgrade() {
        s.dirty_read.store(true, Ordering::SeqCst);
        s.watch_notify.notify_one();
      }
    });
    let (bg, notify) = (self.clone(), Arc::clone(&st.watch_notify));
    let task = Some(tokio::spawn(async move {
      loop {
        notify.notified().await;
        loop {
          if lock(&bg.state.inner).disposed {
            return;
          }
          let (mut res, deadline) = (bg.flush().await, tokio::time::Instant::now() + std::time::Duration::from_millis(500));
          while res.is_err() && tokio::time::Instant::now() < deadline {
            if lock(&bg.state.inner).disposed {
              return;
            }
            let next_tick = (tokio::time::Instant::now() + std::time::Duration::from_millis(30)).min(deadline);
            tokio::select! { biased; _ = notify.notified() => {}, _ = tokio::time::sleep_until(next_tick) => {} }
            if lock(&bg.state.inner).disposed {
              return;
            }
            bg.state.dirty_read.store(true, Ordering::SeqCst);
            res = bg.flush().await;
          }
          if !(res.is_ok() && bg.state.dirty_read.load(Ordering::SeqCst)) {
            break;
          }
        }
      }
    }));
    lock(&st.inner).watch = Some(WatchGuard { watcher, unsub: Some(unsub), task });
    Ok(())
  }
  pub fn url(&self) -> &Url {
    &self.state.url
  }
  pub fn watched_urls(&self) -> Vec<Url> {
    std::iter::once(&self.state.url).chain(self.state.overlay_urls.iter().flatten()).cloned().collect()
  }
  pub fn effective_tree(&self) -> Vec<ConfigValue> {
    lock(&self.state.inner).effective_tree.clone()
  }
  pub fn revision(&self) -> u64 {
    lock(&self.state.inner).revision
  }
  pub fn children(&self) -> Vec<(String, Fiber)> {
    lock(&self.state.inner).group.children()
  }
  pub fn wasm_plugins(&self) -> WasmPluginTable {
    lock(&self.state.inner).wasm.plugins.clone()
  }
  pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
    lock(&self.state.inner).ledger.verify()
  }
  pub fn ledger_snapshot(&self) -> IntegrityLedger {
    lock(&self.state.inner).ledger.clone()
  }
  #[doc(hidden)]
  pub fn prevalidated_wasm_len(&self) -> usize {
    lock(&lock(&self.state.inner).wasm.prevalidated).len()
  }

  pub fn subscribe_reload(&self) -> tokio::sync::watch::Receiver<u64> {
    self.state.reload_tx.subscribe()
  }
  pub async fn refresh(&self) -> Result<(), IncludeError> {
    self.state.dirty_read.store(true, Ordering::SeqCst);
    self.flush().await
  }
  fn bump_revision_with(&self, f: impl FnOnce(&mut IncludeInner)) {
    let mut i = lock(&self.state.inner);
    f(&mut i);
    i.revision = i.revision.wrapping_add(1);
  }
  pub async fn refresh_with_env(&self, env: Arc<HashMap<String, String>>) -> Result<(), IncludeError> {
    self.bump_revision_with(|i| (i.env, i.env_dirty) = (env, true));
    self.refresh().await
  }
  pub async fn refresh_with_patches(&self, patches: Vec<PatchOptions>) -> Result<(), IncludeError> {
    self.bump_revision_with(|i| (i.programmatic_patches, i.patches_dirty) = (patches, true));
    self.refresh().await
  }
  pub async fn flush(&self) -> Result<(), IncludeError> {
    let _guard = self.state.flush_lock.lock().await;
    if self.state.dirty_read.swap(false, Ordering::SeqCst) {
      self.read_and_reconcile().await?;
    }
    Ok(())
  }
  pub async fn settle(&self) -> Result<(), IncludeError> {
    let group = lock(&self.state.inner).group.clone();
    group.settle().await?;
    Ok(())
  }

  pub async fn dispose(&self) -> Result<(), IncludeError> {
    let (group, watch) = {
      let mut i = lock(&self.state.inner);
      if i.disposed {
        return Ok(());
      }
      i.disposed = true;
      lock(&i.wasm.prevalidated).clear();
      (i.group.clone(), i.watch.take())
    };
    self.state.watch_notify.notify_one();
    drop(watch);
    group.dispose().await;
    Ok(())
  }
}
fn fmt_path(path: &[PathSegment]) -> String {
  path.iter().fold(String::from("$"), |mut out, s| {
    let _ = match s {
      PathSegment::Key(k) => fmt::Write::write_fmt(&mut out, format_args!(".{k}")),
      PathSegment::Index(i) => fmt::Write::write_fmt(&mut out, format_args!("[{i}]")),
    };
    out
  })
}
fn diff_group(prev: &[ConfigValue], next: &[ConfigValue]) -> Vec<GroupAction> {
  if prev.is_empty() {
    return next.iter().filter_map(|d| d.spec_id().map(|id| GroupAction::Create { id: id.to_owned(), config: d.clone() })).collect();
  }
  if prev == next {
    return Vec::new();
  }
  let mut prev_map: FxHashMap<&str, (usize, &ConfigValue)> = FxHashMap::with_capacity_and_hasher(prev.len(), Default::default());
  prev.iter().enumerate().filter_map(|(idx, d)| d.spec_id().map(|id| (id, (idx, d)))).for_each(|(id, v)| _ = prev_map.insert(id, v));
  let (mut matched, mut rest) = (vec![false; prev.len()], Vec::new());
  for d in next {
    let Some(id) = d.spec_id() else { continue };
    match prev_map.get(id) {
      None => rest.push(GroupAction::Create { id: id.to_owned(), config: d.clone() }),
      Some(&(slot, o)) => {
        matched[slot] = true;
        if o != d {
          rest.push(GroupAction::Update { id: id.to_owned(), config: d.clone() });
        }
      }
    }
  }
  let mut actions: Vec<GroupAction> = prev.iter().enumerate().filter(|&(idx, _)| !matched[idx]).filter_map(|(_, d)| d.spec_id().map(|id| GroupAction::Remove { id: id.to_owned() })).collect();
  actions.extend(rest);
  actions
}
fn ensure_valid(decls: &[ConfigValue]) -> Result<(), CoreError> {
  let mut seen: FxHashSet<&str> = FxHashSet::with_capacity_and_hasher(decls.len(), Default::default());
  if decls.iter().all(|d| d.as_object_ref().and_then(|o| o.get("id")).and_then(ConfigValue::as_str).is_some_and(|id| !id.is_empty() && seen.insert(id))) {
    return Ok(());
  }
  let mut counts: FxHashMap<&str, usize> = FxHashMap::with_capacity_and_hasher(decls.len(), Default::default());
  decls.iter().filter_map(decl_id).filter(|s| !s.is_empty()).for_each(|id| *counts.entry(id).or_default() += 1);
  let issues: Vec<String> = decls
    .iter()
    .enumerate()
    .filter_map(|(i, d)| match (d.as_object_ref(), decl_id(d)) {
      (None, _) => Some(format!("declaration must be an object (at {i})")),
      (_, None | Some("")) => Some(format!("id is required (at {i}.id)")),
      (_, Some(id)) if counts.get(id).copied().unwrap_or(0) > 1 => Some(format!("duplicate id {id} (at {i}.id)")),
      _ => None,
    })
    .collect();
  Err(CoreError::custom(format!("invalid group config: {}", issues.join("; "))))
}
fn parse_decl_inject(decl: &ConfigValue) -> Result<Inject, CoreError> {
  let Some(raw) = decl.get("inject") else { return Ok(Inject::empty()) };
  let mut inject = Inject::empty();
  match raw {
    ConfigValue::String(n) if !n.is_empty() => inject = inject.with_name(normalize_service_alias(n)),
    ConfigValue::Array(items) => inject = items.iter().filter_map(ConfigValue::as_str).filter(|s| !s.is_empty()).fold(inject, |i, n| i.with_name(normalize_service_alias(n))),
    ConfigValue::Object(entries) => {
      for (svc, raw_spec) in entries.iter().filter(|(s, _)| !s.is_empty()) {
        let canon = normalize_service_alias(svc);
        let optional = matches!(raw_spec, ConfigValue::Object(_) if matches!(raw_spec.get("required"), Some(ConfigValue::Bool(false))));
        match raw_spec {
          ConfigValue::Bool(false) | ConfigValue::Null => {}
          ConfigValue::Bool(true) => inject = inject.with_name(canon),
          ConfigValue::Object(obj) if optional && obj.iter().all(|(k, _)| k == "required") => inject = inject.optional_name(canon),
          other if svc == Fs::NAME => inject = add_inject_meta(inject, optional, svc.clone(), parse_fs_intercept(other)?),
          other if svc == LoggerService::NAME || svc == "logger" => inject = add_inject_meta(inject, optional, LoggerService::NAME.to_owned(), parse_logger_intercept(other)?),
          other if svc == TEMPLATE_SERVICE_NAME || svc == "template" => {
            #[cfg(feature = "template")]
            {
              inject = add_inject_meta(inject, optional, TEMPLATE_SERVICE_NAME.to_owned(), parse_template_intercept(other)?);
            }
            #[cfg(not(feature = "template"))]
            {
              let _ = other;
              return Err(crate::wasm_host::cerr("built-in service `std:template` is not enabled in this build"));
            }
          }
          other => inject = add_inject_meta(inject, optional, svc.clone(), other.clone()),
        }
      }
    }
    _ => {}
  }
  Ok(inject)
}
enum IsolateTarget<'a> {
  Local,
  Global(&'a str),
}
fn parse_decl_isolates(decl: &ConfigValue) -> Result<Vec<(String, IsolateTarget<'_>)>, String> {
  let entries = match decl.get("isolate") {
    None | Some(ConfigValue::Null) => return Ok(Vec::new()),
    Some(ConfigValue::Object(e)) => e,
    Some(o) => return Err(format!("isolate must be object, got {}", o.kind())),
  };
  let mut out = Vec::with_capacity(entries.len());
  for (svc, raw_t) in entries.iter().filter(|(s, _)| !s.is_empty()) {
    let canon = normalize_service_alias(svc).to_owned();
    match raw_t {
      ConfigValue::Null | ConfigValue::Bool(false) => {}
      ConfigValue::Bool(true) => out.push((canon, IsolateTarget::Local)),
      ConfigValue::String(l) if !l.trim().is_empty() => out.push((canon, IsolateTarget::Global(l))),
      ConfigValue::String(_) => return Err(format!("isolate.{svc} label empty")),
      o => return Err(format!("isolate.{svc} invalid: {}", o.kind())),
    }
  }
  Ok(out)
}
fn apply_decl_isolates(base_ctx: &Context, decl: &ConfigValue, local_realms: &mut HashMap<String, RealmId>, global_realms: &GlobalRealmMap) -> Result<Context, CoreError> {
  let parsed = parse_decl_isolates(decl).map_err(crate::wasm_host::cerr)?;
  if parsed.is_empty() {
    return Ok(base_ctx.clone());
  }
  let mut batch = Vec::with_capacity(parsed.len());
  for (canon, target) in parsed {
    let id = match target {
      IsolateTarget::Local => *local_realms.entry(canon.clone()).or_default(),
      IsolateTarget::Global(l) => *lock(global_realms).entry((canon.clone(), l.to_owned())).or_default(),
    };
    batch.push((canon, Some(id)));
  }
  Ok(base_ctx.isolate_named_batch(batch))
}
type InterceptBatch = Vec<(String, Arc<dyn Any + Send + Sync>)>;
pub(crate) fn parse_decl_intercepts(decl: &ConfigValue) -> Result<InterceptBatch, (&'static str, String)> {
  let entries = match decl.get("intercept") {
    None | Some(ConfigValue::Null) => return Ok(Vec::new()),
    Some(ConfigValue::Object(e)) => e,
    Some(o) => return Err(("INVALID_CONFIG", format!("intercept must be object, got {}", o.kind()))),
  };
  let mut batch: Vec<(String, Arc<dyn Any + Send + Sync>)> = Vec::with_capacity(entries.len() * 2);
  for (svc, meta) in entries.iter().filter(|(s, m)| !s.is_empty() && !matches!(m, ConfigValue::Null)) {
    if svc == Fs::NAME {
      batch.push((Fs::NAME.to_owned(), Arc::new(parse_fs_intercept(meta).map_err(|e| ("INVALID_CONFIG", e.to_string()))?)));
    } else if svc == LoggerService::NAME || svc == "logger" {
      batch.push((LoggerService::NAME.to_owned(), Arc::new(parse_logger_intercept(meta).map_err(|e| ("INVALID_CONFIG", e.to_string()))?)));
    } else if svc == TEMPLATE_SERVICE_NAME || svc == "template" {
      #[cfg(feature = "template")]
      batch.push((TEMPLATE_SERVICE_NAME.to_owned(), Arc::new(parse_template_intercept(meta).map_err(|e| ("INVALID_CONFIG", e.to_string()))?)));
      #[cfg(not(feature = "template"))]
      return Err(("FEATURE_DISABLED", "built-in service `std:template` is not enabled in this build".into()));
    } else {
      batch.push((svc.clone(), Arc::new(meta.clone())));
      batch.push((svc.clone(), Arc::new(Some(meta.clone()))));
    }
  }
  Ok(batch)
}

fn apply_decl_intercepts(ctx: &Context, decl: &ConfigValue) -> Result<Context, CoreError> {
  let batch = parse_decl_intercepts(decl).map_err(|(_, msg)| crate::wasm_host::cerr(msg))?;
  if batch.is_empty() {
    return Ok(ctx.clone());
  }
  Ok(ctx.intercept_named_batch(batch))
}
fn prevalidate_decl_fields(decl: &ConfigValue) -> Result<(), HostError> {
  parse_decl_isolates(decl).map_err(|msg| HostError::new("INVALID_CONFIG", msg))?;
  parse_decl_intercepts(decl).map_err(|(code, msg)| HostError::new(code, msg))?;
  parse_decl_inject(decl).map_err(|e| HostError::new("INVALID_CONFIG", e.to_string()))?;
  Ok(())
}
fn build_spec_spawner_from_env(env: SpecRuntimeEnv) -> SpecSpawner {
  Arc::new(move |parent_ctx, decl| spawn_decl_fiber(parent_ctx, decl, &env))
}
fn push_provide_key(out: &mut Vec<String>, raw: &str) {
  if raw.is_empty() {
    return;
  }
  let canon = normalize_service_alias(raw);
  if !out.iter().any(|k| k == canon) {
    out.push(canon.to_owned());
  }
}
fn collect_decl_provides(decl: &ConfigValue, env: &SpecRuntimeEnv) -> Vec<String> {
  let mut keys = Vec::new();
  if let Some(raw) = decl.get("provide") {
    match raw {
      ConfigValue::String(n) => push_provide_key(&mut keys, n),
      ConfigValue::Array(items) => items.iter().filter_map(ConfigValue::as_str).for_each(|n| push_provide_key(&mut keys, n)),
      ConfigValue::Object(entries) => entries.iter().filter(|(_, v)| !matches!(v, ConfigValue::Bool(false) | ConfigValue::Null)).for_each(|(svc, _)| push_provide_key(&mut keys, svc)),
      _ => {}
    }
  }
  let name = crate::wasm_host::decl_name(decl);
  if name != GROUP_NAME
    && let Some(comp) = env.components.get(name)
  {
    comp.provide_deps().iter().for_each(|n| push_provide_key(&mut keys, n));
  }
  keys
}
fn find_disposing_owner(provider: Fiber) -> Option<Fiber> {
  let mut cur = Some(provider);
  while let Some(fiber) = cur {
    if fiber.is_disposed() && fiber.state() != FiberState::Disposed {
      return Some(fiber);
    }
    cur = fiber.parent().map(|p| p.fiber().clone());
  }
  None
}
async fn wait_disposing_providers(iso: &Context, decl: &ConfigValue, env: &SpecRuntimeEnv) {
  for key in collect_decl_provides(decl, env) {
    loop {
      if iso.fiber().is_disposed() {
        return;
      }
      let Some(owner) = iso.service_provider(&key).and_then(find_disposing_owner) else {
        break;
      };
      if owner.settle().await != FiberSnapshot::Disposed {
        tokio::task::yield_now().await;
      }
    }
  }
}
async fn start_inner(iso: &Context, decl: &ConfigValue, env: &SpecRuntimeEnv) -> Result<Option<Fiber>, CoreError> {
  if is_decl_disabled(decl) {
    return Ok(None);
  }
  wait_disposing_providers(iso, decl, env).await;
  let f = spawn_inner(iso, decl, env).await?;
  f.await_active().await?;
  Ok(Some(f))
}
fn validate_and_diff(prev: &[ConfigValue], next: Vec<ConfigValue>, components: &ComponentMap) -> Result<StagedReconcile, IncludeError> {
  let actions = diff_group(prev, &next);
  actions.iter().try_for_each(|a| match a {
    GroupAction::Create { config, .. } | GroupAction::Update { config, .. } => validate_decl_target(config, components, false),
    _ => Ok(()),
  })?;
  Ok(StagedReconcile { effective_tree: next, actions })
}
fn actions_have_wasm(actions: &[GroupAction], components: &ComponentMap) -> bool {
  fn has_wasm(decl: &ConfigValue, components: &ComponentMap, anc_dis: bool) -> bool {
    let (dis, name) = (anc_dis || is_decl_disabled(decl), crate::wasm_host::decl_name(decl));
    if name == GROUP_NAME { extract_group_items_slice(decl).iter().any(|item| has_wasm(item, components, dis)) } else { !dis && !components.contains(name) && is_wasm_path(name) }
  }
  actions.iter().any(|a| matches!(a, GroupAction::Create { config, .. } | GroupAction::Update { config, .. } if has_wasm(config, components, false)))
}

fn validate_decl_target(decl: &ConfigValue, components: &ComponentMap, anc_dis: bool) -> Result<(), HostError> {
  let name = crate::wasm_host::decl_name(decl);
  ensure(!(cordis_package_wasm::wasm_policy::is_forbidden_native_extension(name)), || HostError::new("NATIVE_MODULE_REJECTED", format!("native dynamic library `{name}` is forbidden")))?;
  let dis = anc_dis || is_decl_disabled(decl);
  if !dis {
    prevalidate_decl_fields(decl)?;
  }
  if name == GROUP_NAME {
    return extract_group_items_slice(decl).iter().try_for_each(|item| validate_decl_target(item, components, dis));
  }
  if dis {
    return Ok(());
  }
  if components.contains(name) {
    if builtin_service_feature(name).is_some()
      && let Some(cfg) = decl.get("config")
    {
      crate::runtime::validate_builtin_service_config(name, cfg).map_err(|e| HostError::new("INVALID_CONFIG", format!("{name}: {e}")))?;
    }
    return Ok(());
  }
  if is_wasm_path(name) {
    crate::wasm_host::parse_decl_wasi_http_routes(decl).map_err(|e| HostError::new("WASI_HTTP_ROUTE_INVALID", e.to_string()))?;
    return Ok(());
  }
  if let Some(cap) = builtin_service_feature(name)
    && !cap.enabled
  {
    return Err(HostError::new("FEATURE_DISABLED", format!("built-in service `{name}` is not enabled in this build; rebuild with `--features {}` or `--features full-services`", cap.feature)));
  }
  Err(HostError::new("MODULE_NOT_FOUND", format!("component `{name}` is not registered")))
}
async fn spawn_inner(ctx: &Context, decl: &ConfigValue, env: &SpecRuntimeEnv) -> Result<Fiber, CoreError> {
  let name = crate::wasm_host::decl_name(decl);
  let inner_ctx = apply_decl_intercepts(ctx, decl)?;
  let decl_inject = parse_decl_inject(decl)?;
  let (comp, cfg): (CoreComponent, Arc<dyn Any + Send + Sync>) = if name == GROUP_NAME {
    let items = extract_group_items_slice(decl).to_vec();
    let mut child_env = env.clone();
    child_env.group_path.push(decl.spec_id().unwrap_or_default().to_owned());
    (Group::component(build_spec_spawner_from_env(child_env)), Arc::new(items))
  } else if let Some(comp) = env.components.get(name) {
    (comp, Arc::new(decl.get("config").cloned().unwrap_or(ConfigValue::Null)))
  } else {
    if is_wasm_path(name) {
      return crate::wasm_host::spawn_wasm_inner_fiber(&inner_ctx, decl, name, &env.group_path, decl_inject, &env.wasm).await;
    }
    return Err(crate::wasm_host::cerr(format!("MODULE_NOT_FOUND: component `{name}` not registered")));
  };
  let merged = merge_component_inject(comp.inject_deps(), decl_inject);
  inner_ctx.use_component_with(comp.with_inject(merged), cfg, FiberOptions::default())
}
fn spawn_decl_fiber(parent_ctx: &Context, decl: ConfigValue, env: &SpecRuntimeEnv) -> Result<Fiber, CoreError> {
  validate_decl_target(&decl, &env.components, false).map_err(|e| crate::wasm_host::cerr(format!("{}: {}", e.code, e.message)))?;
  let env = env.clone();
  let spec_name = crate::wasm_host::decl_name(&decl);
  let controller = CoreComponent::with_config_async::<ConfigValue, _>(move |ctx, initial_cfg| {
    let env = env.clone();
    Box::pin(async move {
      let init = Arc::unwrap_or_clone(initial_cfg);
      let (base_ctx, mut realms) = (ctx.clone(), HashMap::new());
      let iso = apply_decl_isolates(&base_ctx, &init, &mut realms, &env.global_realms)?;
      let inner = start_inner(&iso, &init, &env).await?;
      let state = Arc::new(Mutex::new((init, realms, inner, false)));
      let (ctrl_signal, abort_st) = (ctx.fiber().signal(), Arc::clone(&state));
      ctrl_signal.on_abort(move || lock(&abort_st).3 = true);
      let (u_st, u_env, u_ctx, u_sig) = (Arc::clone(&state), env, base_ctx, ctrl_signal);
      let _sub = ctx.fiber().on_update(move |next_cfg, _| {
        let (u_st, u_env, u_ctx, u_sig) = (Arc::clone(&u_st), u_env.clone(), u_ctx.clone(), u_sig.clone());
        Box::pin(async move {
          let next = Arc::unwrap_or_clone(next_cfg.downcast::<ConfigValue>().map_err(|_| crate::wasm_host::cerr("spec update config type mismatch"))?);
          let (old, iso) = {
            let mut st = lock(&u_st);
            if st.3 || u_sig.is_aborted() || st.0 == next {
              return Ok(());
            }
            let iso = apply_decl_isolates(&u_ctx, &next, &mut st.1, &u_env.global_realms)?;
            st.0 = next.clone();
            (st.2.take(), iso)
          };
          if let Some(prev) = old {
            let _ = prev.dispose().await;
          }
          if lock(&u_st).3 || u_sig.is_aborted() {
            return Ok(());
          }
          let started = start_inner(&iso, &next, &u_env).await?;
          let dispose = {
            let mut st = lock(&u_st);
            if st.3 || u_sig.is_aborted() { started } else { std::mem::replace(&mut st.2, started) }
          };
          if let Some(f) = dispose {
            let _ = f.dispose().await;
          }
          Ok(())
        })
      })?;
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          let prev = {
            let mut st = lock(&state);
            (st.3 = true, st.2.take()).1
          };
          if let Some(f) = prev {
            _ = f.dispose().await;
          }
          Ok(())
        })
      }))
    })
  })
  .with_name(format!("spec:{spec_name}"));
  parent_ctx.use_component_with(controller, Arc::new(decl), FiberOptions::default())
}
fn resolve_effective_tree(
  base_items: &[ConfigValue], overlay_layers: &[Vec<ConfigValue>], programmatic_patches: &[PatchOptions], env: &HashMap<String, String>, env_prefix: Option<&str>, env_separator: &str,
  cli_overrides: &[(String, String)],
) -> Result<Vec<ConfigValue>, IncludeError> {
  let mut combined = if overlay_layers.is_empty() {
    Vec::new()
  } else {
    let slices: Vec<&[ConfigValue]> = overlay_layers.iter().map(Vec::as_slice).collect();
    overlay_layers_to_patches(base_items, &slices)
  };
  combined.extend_from_slice(programmatic_patches);
  let candidate = if combined.is_empty() { base_items.to_vec() } else { apply_patches(base_items, &combined).data };
  let (resolved, _) = crate::config::apply_env_and_overrides_generic(
    &ConfigValue::Array(candidate),
    env,
    env.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    crate::config::EnvOverrideOptions { sources: None, prefix: env_prefix, separator: env_separator, cli_overrides },
    None,
  )
  .map_err(LoadReconcileError::EnvInterpolation)?;
  Ok(match resolved {
    ConfigValue::Array(items) => items,
    _ => Vec::new(),
  })
}
fn composite_digest(base: Blake3Hash, overlays: &[Option<Blake3Hash>; 3]) -> Blake3Hash {
  if overlays.iter().all(Option::is_none) {
    return base;
  }
  let mut buf = [0u8; 32 + 3 * 33];
  buf[..32].copy_from_slice(base.as_bytes());
  for (i, h) in overlays.iter().enumerate() {
    if let Some(h) = h {
      buf[32 + i * 33] = 1;
      buf[33 + i * 33..65 + i * 33].copy_from_slice(h.as_bytes());
    }
  }
  blake3_hash(&buf)
}

struct WasmValidationCtx<'a> {
  base_dir: Option<&'a std::path::Path>,
  loader: Option<&'a cordis_package_wasm::WasmPluginLoader>,
  preloaded_manifests: &'a HashMap<String, cordis_package_wasm::WasmPluginManifest>,
  verified_manifests: &'a HashMap<std::path::PathBuf, cordis_package_wasm::WasmPluginManifest>,
  cli_inject: &'a [String],
}

fn validate_wasm_actions_sync(actions: &[GroupAction], components: &ComponentMap, ctx: &WasmValidationCtx<'_>) -> Result<PrevalidatedWasmMap, HostError> {
  fn walk_scoped(decl: &ConfigValue, components: &ComponentMap, ctx: &WasmValidationCtx<'_>, group_path: &mut Vec<String>, out: &mut PrevalidatedWasmMap) -> Result<(), HostError> {
    if is_decl_disabled(decl) {
      return Ok(());
    }
    let name = crate::wasm_host::decl_name(decl);
    if name == GROUP_NAME {
      group_path.push(decl.spec_id().unwrap_or_default().to_owned());
      extract_group_items_slice(decl).iter().try_for_each(|item| walk_scoped(item, components, ctx, group_path, out))?;
      group_path.pop();
    } else if !components.contains(name) && is_wasm_path(name) {
      let prepared = crate::wasm_host::prepare_wasm_decl_with_verified(decl, name, ctx.base_dir, ctx.loader, ctx.preloaded_manifests, ctx.verified_manifests, ctx.cli_inject)
        .map_err(|(c, m)| HostError::new(c, m))?;
      out.insert((group_path.clone(), decl.spec_id().map(str::to_owned), name.to_owned()), prepared);
    }
    Ok(())
  }
  let (mut out, mut group_path) = (HashMap::new(), Vec::new());
  actions.iter().try_for_each(|a| match a {
    GroupAction::Create { config, .. } | GroupAction::Update { config, .. } => walk_scoped(config, components, ctx, &mut group_path, &mut out),
    _ => Ok(()),
  })?;
  Ok(out)
}
async fn prevalidate_wasm_actions_async(actions: Vec<GroupAction>, wasm: WasmSpawnerState, components: ComponentMap) -> Result<PrevalidatedWasmMap, HostError> {
  if !actions_have_wasm(&actions, &components) {
    return Ok(HashMap::new());
  }
  let loader = wasm.ensure_loader_async().await.map_err(|e| HostError::new("WASM_LOADER_INIT_FAILED", e.to_string()))?;
  let (base_dir, preloaded_manifests, cli_inject) = (wasm.base_dir.clone(), Arc::clone(&wasm.preloaded_manifests), Arc::clone(&wasm.cli_inject));
  let verified_manifests: HashMap<std::path::PathBuf, cordis_package_wasm::WasmPluginManifest> =
    lock(&wasm.verified_boot).iter().filter_map(|(p, b)| b.manifest.as_ref().map(|m| (p.clone(), m.clone()))).collect();
  crate::blocking(
    move || {
      validate_wasm_actions_sync(
        &actions,
        &components,
        &WasmValidationCtx { base_dir: base_dir.as_deref(), loader: Some(&loader), preloaded_manifests: &preloaded_manifests, verified_manifests: &verified_manifests, cli_inject: &cli_inject },
      )
    },
    |e| HostError::new("WASM_PREVALIDATE_JOIN_ERROR", e.to_string()),
  )
  .await
}

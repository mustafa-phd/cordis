use crate::config::{InterpolationIssue, SourceLocation, builtin_service_feature};
use crate::macros::{FxHashMap, FxHashSet};
#[cfg(feature = "template")]
use crate::wasm_host::parse_template_intercept;
use crate::wasm_host::{VerifiedBootEntry, WasmPluginTable, WasmSpawnerState, parse_fs_intercept};
use crate::yaml::{PatchOptions, YamlError, apply_patches, overlay_layers_to_patches, parse_overlay_yaml, resolve_overlay_paths};
use crate::{DEFAULT_ENV_SEPARATOR, GROUP_NAME, MAX_CONFIG_FILE_BYTES, ensure};
use cordis_core::lock::lock;
use cordis_core::{AggregateError, Component as CoreComponent, Context, CoreError, EffectOutput, Fiber, FiberOptions, Inject, RealmId, Service};
use cordis_fs::{Fs, FsError, FsErrorCode, PathInput, WatchFilter, WatchOptions, Watcher};
use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger, blake3_hash};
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
use std::sync::{Arc, Mutex};
use url::Url;

pub_structs! {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct DiagnosticWarning { format: String, args: Vec<String> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct HostError { code: String, message: String, location: Option<SourceLocation> }
  #[derive(Debug, Clone)]
  pub struct IncludeConfig {
    path: String, mode: Option<String>, initial: Option<Vec<ConfigValue>>, patches: Vec<PatchOptions>, watch: bool,
    env: Option<Arc<HashMap<String, String>>>, env_prefix: Option<String>, env_separator: String, cli_overrides: Vec<(String, String)>,
    wasm_manifests: HashMap<String, cordis_package_wasm::WasmPluginManifest>,
    wasm_inject: Vec<String>,
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), not(feature = "template")))]
const TEMPLATE_SERVICE_NAME: &str = "std:template";
pub fn group_members(value: &ConfigValue) -> Option<&[ConfigValue]> {
  (value.spec_name() == Some(GROUP_NAME)).then(|| value.get("config")?.as_array()).flatten()
}
// ── Errors & diagnostics ────────────────────────────────────────────────────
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
impl_err!(HostError, |s, f| write!(f, "{}: {}", s.code, s.message));
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoadReconcileError {
  Yaml(Vec<YamlError>),
  EnvInterpolation(Vec<InterpolationIssue>),
  Host(HostError),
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
      many => {
        write!(f, "Found {} {label} errors:", many.len())?;
        for item in many {
          write!(f, "\n  - {item}")?;
        }
        Ok(())
      }
    }
  }
}
impl std::error::Error for LoadReconcileError {}
macro_rules! define_include_errors {
  ($($var:ident $(($ty:ty))? => |$v:ident| $fmt:expr),* $(,)?) => {
    #[derive(Debug)]
    pub enum IncludeError { $($var $(($ty))?),* }
    impl fmt::Display for IncludeError {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self { $(define_include_errors!(@bind $var $(($ty))? => $v) => write!(f, "{}", $fmt)),* }
      }
    }
    impl std::error::Error for IncludeError {}
  };
  (@bind $var:ident ($ty:ty) => $v:ident) => { Self::$var($v) };
  (@bind $var:ident => $v:ident) => { Self::$var };
}
define_include_errors!(
  UnsupportedExtension(String) => |p| format!("unsupported config file extension: {p}"),
  Fs(FsError) => |e| format!("fs error: {e}"),
  LoadReconcile(LoadReconcileError) => |e| format!("config load/reconcile error: {e}"),
  Host(HostError) => |e| format!("host error: {e}"),
  Core(CoreError) => |e| format!("core error: {e}"),
  Aggregate(AggregateError) => |e| format!("{e}"),
  NotFound(String) => |p| format!("config file not found: {p}"),
  InvalidConfig(String) => |m| format!("invalid config: {m}"),
  Integrity(IntegrityError) => |e| format!("integrity error: {e}"),
);
impl_from_err!(LoadReconcileError; Vec<YamlError> => Yaml, HostError => Host);
impl_from_err!(IncludeError; FsError => Fs, LoadReconcileError => LoadReconcile, HostError => Host, CoreError => Core, AggregateError => Aggregate, IntegrityError => Integrity);
// ── Group reconciliation ────────────────────────────────────────────────────
const GROUP_META_KEY: &str = "cordis.group";
pub type SpecSpawner = Arc<dyn Fn(&Context, ConfigValue) -> Result<Fiber, CoreError> + Send + Sync + 'static>;
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GroupAction {
  Create { id: String, config: ConfigValue },
  Update { id: String, config: ConfigValue },
  Remove { id: String },
}
priv_structs! {
  #[derive(Clone)] pub struct Group { ctx: Context, spawner: SpecSpawner, state: Arc<Mutex<GroupState>> }
  #[derive(Clone, Default)] pub struct ComponentMap { entries: Arc<Mutex<HashMap<String, CoreComponent>>> }
  #[derive(Clone)] struct SpecRuntimeEnv { components: ComponentMap, global_realms: GlobalRealmMap, wasm: WasmSpawnerState }
  struct StagedReconcile { effective_tree: Vec<ConfigValue>, actions: Vec<GroupAction> }
  pub(crate) struct PreloadedInclude { digest: Blake3Hash, pub(crate) effective_tree: Vec<ConfigValue> }
  #[derive(Clone)] pub struct Include { state: Arc<IncludeState> }
  #[derive(Default)]
  struct GroupState { config: Vec<ConfigValue>, config_index: FxHashMap<String, usize>, children: FxHashMap<String, Fiber>, disposed: bool }
  struct WatchGuard { watcher: Arc<Watcher>, unsub: Option<Box<dyn FnOnce() + Send>>, task: Option<tokio::task::JoinHandle<()>> }
  struct IncludeInner {
    group: Group, components: ComponentMap, wasm: WasmSpawnerState, effective_tree: Vec<ConfigValue>,
    programmatic_patches: Vec<PatchOptions>, patches_dirty: bool, env: Arc<HashMap<String, String>>, env_prefix: Option<String>,
    env_separator: String, cli_overrides: Vec<(String, String)>, env_dirty: bool, revision: u64, cached_digest: Option<Blake3Hash>,
    ledger: IntegrityLedger, watch: Option<WatchGuard>, disposed: bool,
  }
  struct IncludeState {
    fs: Fs, url: Url, overlay_urls: [Option<Url>; 3], dirty_read: AtomicBool,
    watch_notify: Arc<tokio::sync::Notify>,
    reload_tx: tokio::sync::watch::Sender<u64>,
    flush_lock: tokio::sync::Mutex<()>,
    inner: Mutex<IncludeInner>,
  }
}
impl GroupState {
  fn rebuild_config_index(&mut self) {
    self.config_index.clear();
    self.config_index.reserve(self.config.len());
    for (idx, decl) in self.config.iter().enumerate() {
      if let Some(id) = decl_id(decl) {
        self.config_index.insert(id.to_owned(), idx);
      }
    }
  }
  fn upsert_cfg(&mut self, id: &str, cfg: &ConfigValue) {
    if let Some(&idx) = self.config_index.get(id) {
      self.config[idx] = cfg.clone();
    } else {
      let idx = self.config.len();
      self.config.push(cfg.clone());
      self.config_index.insert(id.to_owned(), idx);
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
  pub fn child(&self, id: &str) -> Option<Fiber> {
    lock(&self.state).children.get(id).cloned()
  }
  pub fn children(&self) -> Vec<(String, Fiber)> {
    let st = lock(&self.state);
    st.config.iter().filter_map(decl_id).filter_map(|id| st.children.get(id).map(|f| (id.to_owned(), f.clone()))).collect()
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
  fn dispose_fibers_bg(&self, fibers: Vec<Fiber>) {
    for f in fibers {
      self.ctx.spawn(Box::pin(async move {
        let _ = f.dispose().await;
      }));
    }
  }
  pub fn apply_actions(&self, actions: &[GroupAction], next_config: Option<Vec<ConfigValue>>) -> Result<(), CoreError> {
    if lock(&self.state).disposed {
      return Ok(());
    }
    let create_count = actions.iter().filter(|a| matches!(a, GroupAction::Create { .. })).count();
    let mut spawned = Vec::with_capacity(create_count);
    if create_count > 0 {
      let child_ctx = self.ctx.extend_with(GROUP_META_KEY, self.clone());
      for action in actions {
        if let GroupAction::Create { config, .. } = action {
          match (self.spawner)(&child_ctx, config.clone()) {
            Ok(f) => spawned.push(f),
            Err(err) => {
              self.dispose_fibers_bg(spawned);
              return Err(err);
            }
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
      let track_config = next_config.is_none();
      let mut removed_slots: HashSet<usize> = HashSet::new();
      let mut spawned_iter = spawned.into_iter();
      for action in actions {
        match action {
          GroupAction::Remove { id } => {
            to_dispose.extend(st.children.remove(id));
            if track_config && let Some(idx) = st.config_index.remove(id) {
              removed_slots.insert(idx);
            }
          }
          GroupAction::Update { id, config } => {
            if track_config {
              st.upsert_cfg(id, config);
            }
            if let Some(f) = st.children.get(id).cloned() {
              to_update.push((f, config.clone()));
            }
          }
          GroupAction::Create { id, config } => {
            let Some(f) = spawned_iter.next() else { return Err(CoreError::custom("missing pre-spawned fiber for GroupAction::Create")) };
            to_dispose.extend(st.children.remove(id));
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
      } else if !removed_slots.is_empty() {
        st.compact_removed(&removed_slots);
      }
    }
    self.dispose_fibers_bg(to_dispose);
    for (f, cfg) in to_update {
      self.ctx.spawn(Box::pin(async move {
        let _ = f.update(Arc::new(cfg)).await;
      }));
    }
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
    let _ = join_all(fibers.into_iter().map(|f| async move {
      let _ = f.dispose().await;
    }))
    .await;
  }
}
// ── Host component registry, intercepts & spec spawner ──────────────────────
type GlobalRealmMap = Arc<Mutex<HashMap<(String, String), RealmId>>>;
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
#[doc(hidden)]
pub fn merge_component_inject(comp: &Inject, decl: Inject) -> Inject {
  if decl.names().is_empty() {
    return comp.clone();
  }
  comp.names().into_iter().fold(decl, |m, n| if m.contains(&n) { m } else { m.with_name(n) })
}
pub fn build_spec_spawner(components: ComponentMap) -> SpecSpawner {
  build_spec_spawner_from_env(SpecRuntimeEnv { components, global_realms: Arc::new(Mutex::new(HashMap::new())), wasm: WasmSpawnerState::new(None, None, Arc::new(HashMap::new())) })
}
// ── Include hot-reload engine ───────────────────────────────────────────────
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
impl Drop for WatchGuard {
  fn drop(&mut self) {
    if let Some(u) = self.unsub.take() {
      u();
    }
    self.watcher.dispose();
    if let Some(t) = self.task.take() {
      t.abort();
    }
  }
}
impl IncludeInner {
  fn commit_staged(&mut self, staged: StagedReconcile) -> Result<(), IncludeError> {
    self.group.apply_actions(&staged.actions, Some(staged.effective_tree.clone()))?;
    self.effective_tree = staged.effective_tree;
    self.revision = self.revision.wrapping_add(1);
    Ok(())
  }
  fn finish_commit(&mut self, staged: StagedReconcile, url: &str, digest: Blake3Hash) -> Result<(), IncludeError> {
    self.commit_staged(staged)?;
    (self.cached_digest, self.env_dirty, self.patches_dirty) = (Some(digest), false, false);
    let _ = self.ledger.append_postcard("include.read", &(url, digest));
    Ok(())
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
  pub(crate) async fn start_with_wasm_loader_and_preloaded(
    ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: cordis_package_wasm::WasmPluginLoader, preloaded: PreloadedInclude,
    verified_boot: HashMap<std::path::PathBuf, VerifiedBootEntry>,
  ) -> Result<Self, IncludeError> {
    Self::start_internal(ctx, fs, config, components, Some(wasm_loader), Some(preloaded), verified_boot).await
  }
  pub(crate) fn clear_verified_boot_cache(&self) {
    lock(&lock(&self.state.inner).wasm.verified_boot).clear();
  }
  fn resolve_config_urls(fs: &Fs, path: &str, mode: Option<&str>) -> Result<(Url, [Option<Url>; 3]), IncludeError> {
    let url = fs.resolve(PathInput::from(path))?;
    let p = url.path();
    ensure(p.ends_with(".yml") || p.ends_with(".yaml") || p.ends_with(".json"), || IncludeError::UnsupportedExtension(p.to_owned()))?;
    let overlay_urls = resolve_overlay_paths(p, mode).map_err(|e| IncludeError::InvalidConfig(e.to_string()))?.map(|o| {
      o.map(|ov_path| {
        let mut u = url.clone();
        u.set_path(&ov_path);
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
    verified_boot: HashMap<std::path::PathBuf, VerifiedBootEntry>,
  ) -> Result<Self, IncludeError> {
    let (url, overlay_urls) = Self::resolve_config_urls(&fs, config.path.as_str(), config.mode.as_deref())?;
    let global_realms: GlobalRealmMap = Arc::new(Mutex::new(HashMap::new()));
    let (wasm, spawner) = {
      let base_dir = url.to_file_path().ok().and_then(|p| p.parent().map(std::path::Path::to_path_buf));
      let loader = match (wasm_loader, base_dir.as_ref()) {
        (Some(l), Some(d)) if l.module_root().is_none() => Some(l.with_module_root(d.clone())),
        (l, _) => l,
      };
      let wasm = WasmSpawnerState::new(loader, base_dir, Arc::new(config.wasm_manifests)).with_cli_inject(config.wasm_inject).with_verified_boot(verified_boot);
      let env = SpecRuntimeEnv { components: components.clone(), global_realms, wasm: wasm.clone() };
      (wasm, build_spec_spawner_from_env(env))
    };
    let env = config.env.unwrap_or_else(|| Arc::new(std::env::vars().collect()));
    let env_separator = if config.env_separator.is_empty() { DEFAULT_ENV_SEPARATOR.to_owned() } else { config.env_separator };
    let group = Group::new(ctx, spawner);
    let (reload_tx, _) = tokio::sync::watch::channel(0u64);
    let include = Self {
      state: Arc::new(IncludeState {
        fs,
        url,
        overlay_urls,
        dirty_read: AtomicBool::new(false),
        watch_notify: Arc::new(tokio::sync::Notify::new()),
        reload_tx,
        flush_lock: tokio::sync::Mutex::new(()),
        inner: Mutex::new(IncludeInner {
          group,
          components,
          wasm,
          effective_tree: Vec::new(),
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
        }),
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
  async fn reconcile_items_async(&self, base_items: &[ConfigValue], overlay_layers: &[Vec<ConfigValue>], digest: Option<Blake3Hash>) -> Result<(), IncludeError> {
    const MAX_RECONCILE_RETRIES: usize = 16;
    let st = &self.state;
    for _ in 0..MAX_RECONCILE_RETRIES {
      let (revision, staged, components, wasm_ctx) = {
        let i = lock(&st.inner);
        if i.disposed {
          return Ok(());
        }
        let next = resolve_effective_tree(base_items, overlay_layers, &i.programmatic_patches, i.env.as_ref(), i.env_prefix.as_deref(), &i.env_separator, &i.cli_overrides)?;
        let staged = validate_and_diff(&i.effective_tree, next, &i.components)?;
        (i.revision, staged, i.components.clone(), i.wasm.clone())
      };
      let prepared = prevalidate_wasm_actions_async(staged.actions.clone(), wasm_ctx, components).await?;
      let mut inner = lock(&st.inner);
      if inner.disposed {
        return Ok(());
      }
      if inner.revision != revision {
        continue;
      }
      let target_rev = revision.wrapping_add(1);
      let prev_active_rev = inner.wasm.active_revision.swap(target_rev, Ordering::AcqRel);
      let mut inserted_keys = Vec::with_capacity(prepared.len());
      {
        let mut pre = lock(&inner.wasm.prevalidated);
        pre.retain(|_, (rev, _, _)| *rev == target_rev);
        for (k, (p, m)) in prepared {
          inserted_keys.push(k.clone());
          pre.insert(k, (target_rev, p, m));
        }
      }
      let commit_res = match digest {
        Some(d) => inner.finish_commit(staged, st.url.as_str(), d),
        None => inner.commit_staged(staged),
      };
      if let Err(err) = commit_res {
        inner.wasm.active_revision.store(prev_active_rev, Ordering::Release);
        let mut pre = lock(&inner.wasm.prevalidated);
        for k in inserted_keys {
          if pre.get(&k).is_some_and(|(rev, _, _)| *rev == target_rev) {
            pre.remove(&k);
          }
        }
        return Err(err);
      }
      let rev = inner.revision;
      drop(inner);
      let _ = st.reload_tx.send(rev);
      return Ok(());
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
          let mut res = bg.flush().await;
          let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(500);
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
  async fn apply_preloaded(&self, pre: PreloadedInclude) -> Result<(), IncludeError> {
    let st = &self.state;
    let (revision, components, wasm) = {
      let i = lock(&st.inner);
      (i.revision, i.components.clone(), i.wasm.clone())
    };
    let staged = validate_and_diff(&[], pre.effective_tree, &components)?;
    let prepared = prevalidate_wasm_actions_async(staged.actions.clone(), wasm, components).await?;
    let mut inner = lock(&st.inner);
    if inner.disposed || inner.revision != revision {
      return Ok(());
    }
    let target_rev = revision.wrapping_add(1);
    let prev_active_rev = inner.wasm.active_revision.swap(target_rev, Ordering::AcqRel);
    let mut inserted_keys = Vec::with_capacity(prepared.len());
    {
      let mut pre_map = lock(&inner.wasm.prevalidated);
      pre_map.retain(|_, (rev, _, _)| *rev == target_rev);
      for (k, (p, m)) in prepared {
        inserted_keys.push(k.clone());
        pre_map.insert(k, (target_rev, p, m));
      }
    }
    if let Err(err) = inner.finish_commit(staged, st.url.as_str(), pre.digest) {
      inner.wasm.active_revision.store(prev_active_rev, Ordering::Release);
      let mut pre_map = lock(&inner.wasm.prevalidated);
      for k in inserted_keys {
        if pre_map.get(&k).is_some_and(|(rev, _, _)| *rev == target_rev) {
          pre_map.remove(&k);
        }
      }
      return Err(err);
    }
    let rev = inner.revision;
    drop(inner);
    let _ = st.reload_tx.send(rev);
    Ok(())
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
  ref_getters! {
    url -> &Url : |s| &s.state.url;
    watched_urls -> Vec<Url> : |s| std::iter::once(&s.state.url).chain(s.state.overlay_urls.iter().flatten()).cloned().collect();
    effective_tree -> Vec<ConfigValue> : |s| lock(&s.state.inner).effective_tree.clone();
    revision -> u64 : |s| lock(&s.state.inner).revision;
    children -> Vec<(String, Fiber)> : |s| lock(&s.state.inner).group.children();
    wasm_plugins -> WasmPluginTable : |s| lock(&s.state.inner).wasm.plugins.clone();
    verify_ledger -> Result<(), IntegrityError> : |s| lock(&s.state.inner).ledger.verify();
    ledger_snapshot -> IntegrityLedger : |s| lock(&s.state.inner).ledger.clone();
    #[doc(hidden)]
    prevalidated_wasm_len -> usize : |s| lock(&lock(&s.state.inner).wasm.prevalidated).len();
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
    self.bump_revision_with(|i| {
      i.env = env;
      i.env_dirty = true;
    });
    self.refresh().await
  }
  pub async fn refresh_with_patches(&self, patches: Vec<PatchOptions>) -> Result<(), IncludeError> {
    self.bump_revision_with(|i| {
      i.programmatic_patches = patches;
      i.patches_dirty = true;
    });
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

pub(crate) fn group_members_mut(value: &mut ConfigValue) -> Option<&mut Vec<ConfigValue>> {
  (value.spec_name() == Some(GROUP_NAME)).then(|| value.get_mut("config")?.as_array_mut()).flatten()
}

fn fmt_path(path: &[PathSegment]) -> String {
  path.iter().fold(String::from("$"), |mut out, s| {
    match s {
      PathSegment::Key(k) => out.push_str(&format!(".{k}")),
      PathSegment::Index(i) => out.push_str(&format!("[{i}]")),
    }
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
  for (idx, d) in prev.iter().enumerate() {
    if let Some(id) = d.spec_id() {
      prev_map.insert(id, (idx, d));
    }
  }
  let (mut matched, mut actions) = (vec![false; prev.len()], Vec::new());
  for d in next {
    let Some(id) = d.spec_id() else { continue };
    match prev_map.get(id) {
      None => actions.push(GroupAction::Create { id: id.to_owned(), config: d.clone() }),
      Some(&(slot, o)) => {
        matched[slot] = true;
        if o != d {
          actions.push(GroupAction::Update { id: id.to_owned(), config: d.clone() });
        }
      }
    }
  }
  actions.extend(prev.iter().enumerate().filter(|&(idx, _)| !matched[idx]).filter_map(|(_, d)| d.spec_id().map(|id| GroupAction::Remove { id: id.to_owned() })));
  actions
}

fn decl_id(decl: &ConfigValue) -> Option<&str> {
  decl.get("id").and_then(ConfigValue::as_str)
}

fn ensure_valid(decls: &[ConfigValue]) -> Result<(), CoreError> {
  let mut seen: FxHashSet<&str> = FxHashSet::with_capacity_and_hasher(decls.len(), Default::default());
  if decls.iter().all(|d| d.as_object_ref().and_then(|o| o.get("id")).and_then(ConfigValue::as_str).is_some_and(|id| !id.is_empty() && seen.insert(id))) {
    return Ok(());
  }
  let mut counts: FxHashMap<&str, usize> = FxHashMap::with_capacity_and_hasher(decls.len(), Default::default());
  for id in decls.iter().filter_map(decl_id).filter(|s| !s.is_empty()) {
    *counts.entry(id).or_default() += 1;
  }
  let issues: Vec<String> = decls
    .iter()
    .enumerate()
    .filter_map(|(i, d)| {
      if d.as_object_ref().is_none() {
        Some(format!("declaration must be an object (at {i})"))
      } else {
        match decl_id(d) {
          None | Some("") => Some(format!("id is required (at {i}.id)")),
          Some(id) if counts.get(id).copied().unwrap_or(0) > 1 => Some(format!("duplicate id {id} (at {i}.id)")),
          _ => None,
        }
      }
    })
    .collect();
  Err(CoreError::custom(format!("invalid group config: {}", issues.join("; "))))
}

fn is_decl_disabled(d: &ConfigValue) -> bool {
  matches!(d.get("disabled"), Some(ConfigValue::Bool(true)))
}

fn extract_group_items_slice(d: &ConfigValue) -> &[ConfigValue] {
  d.get("config").and_then(ConfigValue::as_array).unwrap_or(&[])
}

fn normalize_service_alias(name: &str) -> &str {
  if name == "template" { TEMPLATE_SERVICE_NAME } else { name }
}

fn add_inject_meta<T: Send + Sync + 'static>(inj: Inject, optional: bool, name: String, meta: T) -> Inject {
  if optional { inj.optional_named_meta(name, meta) } else { inj.with_named_meta(name, meta) }
}

fn parse_decl_inject(decl: &ConfigValue) -> Result<Inject, CoreError> {
  let Some(raw) = decl.get("inject") else { return Ok(Inject::empty()) };
  let mut inject = Inject::empty();
  match raw {
    ConfigValue::String(n) if !n.is_empty() => inject = inject.with_name(normalize_service_alias(n).to_owned()),
    ConfigValue::Array(items) => {
      for n in items.iter().filter_map(ConfigValue::as_str).filter(|s| !s.is_empty()) {
        inject = inject.with_name(normalize_service_alias(n).to_owned());
      }
    }
    ConfigValue::Object(entries) => {
      for (svc, raw_spec) in entries {
        if svc.is_empty() {
          continue;
        }
        let canon = normalize_service_alias(svc);
        let optional = matches!(raw_spec, ConfigValue::Object(_) if matches!(raw_spec.get("required"), Some(ConfigValue::Bool(false))));
        match raw_spec {
          ConfigValue::Bool(false) | ConfigValue::Null => {}
          ConfigValue::Bool(true) => inject = inject.with_name(canon.to_owned()),
          ConfigValue::Object(obj) if optional && obj.iter().all(|(k, _)| k == "required") => inject = inject.optional_name(canon.to_owned()),
          other if svc == Fs::NAME => inject = add_inject_meta(inject, optional, svc.clone(), parse_fs_intercept(other)?),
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

fn apply_decl_isolates(base_ctx: &Context, decl: &ConfigValue, local_realms: &mut HashMap<String, RealmId>, global_realms: &GlobalRealmMap) -> Result<Context, CoreError> {
  let entries = match decl.get("isolate") {
    None | Some(ConfigValue::Null) => return Ok(base_ctx.clone()),
    Some(ConfigValue::Object(e)) => e,
    Some(o) => return Err(crate::wasm_host::cerr(format!("isolate must be object, got {}", o.kind()))),
  };
  let mut batch = Vec::with_capacity(entries.len());
  for (svc, raw_t) in entries {
    if svc.is_empty() {
      continue;
    }
    let canon = normalize_service_alias(svc);
    let id = match raw_t {
      ConfigValue::Null | ConfigValue::Bool(false) => continue,
      ConfigValue::Bool(true) => *local_realms.entry(canon.to_owned()).or_default(),
      ConfigValue::String(l) if !l.trim().is_empty() => *lock(global_realms).entry((canon.to_owned(), l.clone())).or_default(),
      ConfigValue::String(_) => return Err(crate::wasm_host::cerr(format!("isolate.{svc} label empty"))),
      o => return Err(crate::wasm_host::cerr(format!("isolate.{svc} invalid: {}", o.kind()))),
    };
    batch.push((canon.to_owned(), Some(id)));
  }
  Ok(base_ctx.isolate_named_batch(batch))
}

fn apply_decl_intercepts(ctx: &Context, decl: &ConfigValue) -> Result<Context, CoreError> {
  let entries = match decl.get("intercept") {
    None | Some(ConfigValue::Null) => return Ok(ctx.clone()),
    Some(ConfigValue::Object(e)) => e,
    Some(o) => return Err(crate::wasm_host::cerr(format!("intercept must be object, got {}", o.kind()))),
  };
  let mut batch: Vec<(String, Arc<dyn Any + Send + Sync>)> = Vec::with_capacity(entries.len() * 2);
  for (svc, meta) in entries {
    if svc.is_empty() || matches!(meta, ConfigValue::Null) {
      continue;
    }
    if svc == Fs::NAME {
      batch.push((Fs::NAME.to_owned(), Arc::new(parse_fs_intercept(meta)?)));
    } else if svc == TEMPLATE_SERVICE_NAME || svc == "template" {
      #[cfg(feature = "template")]
      batch.push((TEMPLATE_SERVICE_NAME.to_owned(), Arc::new(parse_template_intercept(meta)?)));
      #[cfg(not(feature = "template"))]
      return Err(crate::wasm_host::cerr("built-in service `std:template` is not enabled in this build"));
    } else {
      batch.push((svc.clone(), Arc::new(meta.clone())));
      batch.push((svc.clone(), Arc::new(Some(meta.clone()))));
    }
  }
  Ok(ctx.intercept_named_batch(batch))
}

fn prevalidate_decl_fields(decl: &ConfigValue) -> Result<(), HostError> {
  if let Some(iso) = decl.get("isolate")
    && !matches!(iso, ConfigValue::Null)
  {
    let Some(entries) = iso.as_object_ref() else {
      return Err(HostError::new("INVALID_CONFIG", format!("isolate must be object, got {}", iso.kind())));
    };
    for (svc, raw_t) in entries {
      if svc.is_empty() {
        continue;
      }
      match raw_t {
        ConfigValue::Null | ConfigValue::Bool(_) => {}
        ConfigValue::String(l) if !l.trim().is_empty() => {}
        ConfigValue::String(_) => return Err(HostError::new("INVALID_CONFIG", format!("isolate.{svc} label empty"))),
        o => return Err(HostError::new("INVALID_CONFIG", format!("isolate.{svc} invalid: {}", o.kind()))),
      }
    }
  }
  if let Some(inter) = decl.get("intercept")
    && !matches!(inter, ConfigValue::Null)
  {
    let Some(entries) = inter.as_object_ref() else {
      return Err(HostError::new("INVALID_CONFIG", format!("intercept must be object, got {}", inter.kind())));
    };
    for (svc, meta) in entries {
      if svc.is_empty() || matches!(meta, ConfigValue::Null) {
        continue;
      }
      if svc == Fs::NAME {
        parse_fs_intercept(meta).map_err(|e| HostError::new("INVALID_CONFIG", e.to_string()))?;
      } else if svc == TEMPLATE_SERVICE_NAME || svc == "template" {
        #[cfg(feature = "template")]
        parse_template_intercept(meta).map_err(|e| HostError::new("INVALID_CONFIG", e.to_string()))?;
        #[cfg(not(feature = "template"))]
        return Err(HostError::new("FEATURE_DISABLED", "built-in service `std:template` is not enabled in this build"));
      }
    }
  }
  parse_decl_inject(decl).map_err(|e| HostError::new("INVALID_CONFIG", e.to_string()))?;
  Ok(())
}

fn validate_decl_target(decl: &ConfigValue, components: &ComponentMap, anc_dis: bool) -> Result<(), HostError> {
  let name = crate::wasm_host::decl_name(decl);
  ensure(!(cordis_package_wasm::wasm_policy::is_forbidden_native_extension(name)), || HostError::new("NATIVE_MODULE_REJECTED", format!("native dynamic library `{name}` is forbidden")))?;
  let dis = anc_dis || is_decl_disabled(decl);
  if !dis {
    prevalidate_decl_fields(decl)?;
  }
  if name == GROUP_NAME {
    for item in extract_group_items_slice(decl) {
      validate_decl_target(item, components, dis)?;
    }
    return Ok(());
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

fn build_spec_spawner_from_env(env: SpecRuntimeEnv) -> SpecSpawner {
  Arc::new(move |parent_ctx, decl| spawn_decl_fiber(parent_ctx, decl, &env))
}

async fn spawn_inner(ctx: &Context, decl: &ConfigValue, env: &SpecRuntimeEnv) -> Result<Fiber, CoreError> {
  let name = crate::wasm_host::decl_name(decl);
  let inner_ctx = apply_decl_intercepts(ctx, decl)?;
  let decl_inject = parse_decl_inject(decl)?;
  let (comp, cfg): (CoreComponent, Arc<dyn Any + Send + Sync>) = if name == GROUP_NAME {
    let items = extract_group_items_slice(decl).to_vec();
    (Group::component(build_spec_spawner_from_env(env.clone())), Arc::new(items))
  } else if let Some(comp) = env.components.get(name) {
    (comp, Arc::new(decl.get("config").cloned().unwrap_or(ConfigValue::Null)))
  } else {
    if is_wasm_path(name) {
      return crate::wasm_host::spawn_wasm_inner_fiber(&inner_ctx, decl, name, decl_inject, &env.wasm).await;
    }
    return Err(crate::wasm_host::cerr(format!("MODULE_NOT_FOUND: component `{name}` not registered")));
  };
  let merged = merge_component_inject(comp.inject_deps(), decl_inject);
  inner_ctx.use_component_with(comp.with_inject(merged), cfg, FiberOptions::default())
}

async fn start_inner(iso: &Context, decl: &ConfigValue, env: &SpecRuntimeEnv) -> Result<Option<Fiber>, CoreError> {
  if is_decl_disabled(decl) {
    return Ok(None);
  }
  let f = spawn_inner(iso, decl, env).await?;
  f.await_active().await?;
  Ok(Some(f))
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
      let ctrl_signal = ctx.fiber().signal();
      let abort_st = Arc::clone(&state);
      ctrl_signal.on_abort(move || {
        lock(&abort_st).3 = true;
      });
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
          let late_or_replaced = {
            let mut st = lock(&u_st);
            if st.3 || u_sig.is_aborted() { started } else { std::mem::replace(&mut st.2, started) }
          };
          if let Some(f) = late_or_replaced {
            let _ = f.dispose().await;
          }
          Ok(())
        })
      })?;
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          let prev = {
            let mut st = lock(&state);
            st.3 = true;
            st.2.take()
          };
          if let Some(f) = prev {
            let _ = f.dispose().await;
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
  let (resolved, _) =
    crate::config::apply_env_and_overrides_generic(&ConfigValue::Array(candidate), env, env.iter().map(|(k, v)| (k.as_str(), v.as_str())), None, env_prefix, env_separator, cli_overrides, None)
      .map_err(LoadReconcileError::EnvInterpolation)?;
  Ok(match resolved {
    ConfigValue::Array(items) => items,
    _ => Vec::new(),
  })
}

fn validate_and_diff(prev: &[ConfigValue], next: Vec<ConfigValue>, components: &ComponentMap) -> Result<StagedReconcile, IncludeError> {
  let actions = diff_group(prev, &next);
  for a in &actions {
    if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
      validate_decl_target(config, components, false)?;
    }
  }
  Ok(StagedReconcile { effective_tree: next, actions })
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

fn actions_have_wasm(actions: &[GroupAction], components: &ComponentMap) -> bool {
  fn has_wasm(decl: &ConfigValue, components: &ComponentMap, anc_dis: bool) -> bool {
    let (dis, name) = (anc_dis || is_decl_disabled(decl), crate::wasm_host::decl_name(decl));
    if name == GROUP_NAME { extract_group_items_slice(decl).iter().any(|item| has_wasm(item, components, dis)) } else { !dis && !components.contains(name) && is_wasm_path(name) }
  }
  actions.iter().any(|a| matches!(a, GroupAction::Create { config, .. } | GroupAction::Update { config, .. } if has_wasm(config, components, false)))
}

#[allow(clippy::type_complexity, clippy::too_many_arguments)]
fn validate_wasm_actions_sync(
  actions: &[GroupAction], base_dir: Option<&std::path::Path>, loader: Option<&cordis_package_wasm::WasmPluginLoader>, components: &ComponentMap,
  preloaded_manifests: &HashMap<String, cordis_package_wasm::WasmPluginManifest>, verified_manifests: &HashMap<std::path::PathBuf, cordis_package_wasm::WasmPluginManifest>, cli_inject: &[String],
) -> Result<HashMap<(Option<String>, String), (std::path::PathBuf, cordis_package_wasm::WasmPluginManifest)>, HostError> {
  let mut out = HashMap::new();
  for a in actions {
    if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
      crate::wasm_host::walk_config_objects(config, &[], &mut |decl, _, dis| {
        let name = crate::wasm_host::decl_name(decl);
        if !dis && name != GROUP_NAME && !components.contains(name) && is_wasm_path(name) {
          let prepared = crate::wasm_host::prepare_wasm_decl_with_verified(decl, name, base_dir, loader, preloaded_manifests, verified_manifests, cli_inject).map_err(|(c, m)| HostError::new(c, m))?;
          out.insert((decl.spec_id().map(str::to_owned), name.to_owned()), prepared);
        }
        Ok(())
      })?;
    }
  }
  Ok(out)
}

#[allow(clippy::type_complexity)]
async fn prevalidate_wasm_actions_async(
  actions: Vec<GroupAction>, wasm: WasmSpawnerState, components: ComponentMap,
) -> Result<HashMap<(Option<String>, String), (std::path::PathBuf, cordis_package_wasm::WasmPluginManifest)>, HostError> {
  if !actions_have_wasm(&actions, &components) {
    return Ok(HashMap::new());
  }
  let loader = wasm.ensure_loader_async().await.map_err(|e| HostError::new("WASM_LOADER_INIT_FAILED", e.to_string()))?;
  let (base_dir, preloaded_manifests, cli_inject) = (wasm.base_dir.clone(), Arc::clone(&wasm.preloaded_manifests), Arc::clone(&wasm.cli_inject));
  let verified_manifests: HashMap<std::path::PathBuf, cordis_package_wasm::WasmPluginManifest> = lock(&wasm.verified_boot).iter().map(|(p, (m, _))| (p.clone(), m.clone())).collect();
  tokio::task::spawn_blocking(move || validate_wasm_actions_sync(&actions, base_dir.as_deref(), Some(&loader), &components, &preloaded_manifests, &verified_manifests, &cli_inject))
    .await
    .map_err(|e| HostError::new("WASM_PREVALIDATE_JOIN_ERROR", e.to_string()))?
}

//! Configuration loading, YAML parsing/dumping, env interpolation, mode overlays,
//! patching, declarative `Group` reconciliation, and `Include` hot-reload.

mod parse;
mod wasm;

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use cordis_core::{AggregateError, Component, Context, CoreError, EffectOutput, Fiber, FiberOptions, Inject, RealmId, Service};
use cordis_fs::{FileRef, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, PathInput, WatchFilter, WatchOptions, Watcher, resolve_path};
use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger, blake3_hash};
use cordis_spec::value::deep_equal;
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use url::Url;

pub const GROUP_NAME: &str = "@cordisjs/group";

pub fn group_members(value: &ConfigValue) -> Option<&[ConfigValue]> {
  (value.spec_name() == Some(GROUP_NAME)).then(|| value.get("config")?.as_array()).flatten()
}

pub fn group_members_mut(value: &mut ConfigValue) -> Option<&mut Vec<ConfigValue>> {
  (value.spec_name() == Some(GROUP_NAME)).then(|| value.get_mut("config")?.as_array_mut()).flatten()
}

pub use cordis_spec::value::{ConfigObject, ConfigValue, PathSegment};
pub use parse::{
  DECL_RESERVED_FIELDS, DEFAULT_ENV_SEPARATOR, DiffLeaf, EnvLookup, InterpolateEnvResponse, InterpolationIssue, InvalidModeError, MAX_EVAL_DEPTH, MAX_EVAL_NODES, MAX_INTERPOLATION_DEPTH,
  PRECEDENCE_BASE, PRECEDENCE_CLI_OVERRIDE, PRECEDENCE_ENV_INTERPOLATION, PRECEDENCE_ENV_PREFIXED, PRECEDENCE_OVERLAY_BASE, PRECEDENCE_PATCH, ParsedDocument, PatchOptions, PatchResult,
  ProvenanceSnapshot, ProvenanceSource, ValueProvenance, YamlError, apply_patches, bind_cli_overrides, bind_prefixed_env, coerce_env_scalar, collect_diff_leaves, dump_yaml, format_yaml_errors,
  interpolate_env, interpolate_env_with, lookup_config_key, lookup_config_key_with_paths, overlay_layers_to_patches, parse_overlay_yaml, parse_yaml, resolve_core_scalar, resolve_overlay_paths,
  validate_mode_name,
};
#[cfg(not(target_arch = "wasm32"))]
pub use parse::{ResolvedConfig, env_origins_for_path, lookup_winning_file, resolve_config_sync};
pub use wasm::decl_wasm_manifest_schema;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub use wasm::{ActiveWasmPlugin, WasmPluginTable, lower_config_value_to_entries, parse_decl_wasm_manifest, validate_decl_wasm_config};

use parse::{ProvenanceMap, interpolate_env_items_with_provenance, parse_top_level_array, record_decls_provenance, record_patches_provenance, snapshot_provenance};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use wasm::{WasmSpawnerState, prevalidate_wasm_actions_async, spawn_wasm_inner_fiber, validate_wasm_actions_sync};

// ── Errors & diagnostics ────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
  pub filename: String,
  pub line: usize,
  pub column: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticWarning {
  pub format: String,
  pub args: Vec<String>,
}

impl DiagnosticWarning {
  pub fn new(format: impl Into<String>, args: Vec<String>) -> Self {
    Self { format: format.into(), args }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostError {
  pub code: String,
  pub message: String,
  pub location: Option<SourceLocation>,
}

impl HostError {
  pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
    Self { code: code.into(), message: message.into(), location: None }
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

fn fmt_path(path: &[PathSegment]) -> String {
  path.iter().fold(String::from("$"), |mut out, s| {
    match s {
      PathSegment::Key(k) => out.push_str(&format!(".{k}")),
      PathSegment::Index(i) => out.push_str(&format!("[{i}]")),
    }
    out
  })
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
impl std::error::Error for IncludeError {}

macro_rules! impl_from_err {
  ($dst:ty; $($ty:ty => $var:ident),* $(,)?) => {
    $(impl From<$ty> for $dst { fn from(err: $ty) -> Self { Self::$var(err) } })*
  };
}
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

pub(crate) fn diff_group(prev: &[ConfigValue], next: &[ConfigValue]) -> Vec<GroupAction> {
  let prev_map: HashMap<&str, &ConfigValue> = prev.iter().filter_map(|d| d.spec_id().map(|id| (id, d))).collect();
  let mut actions = Vec::new();
  let mut next_ids = HashSet::with_capacity(next.len());
  for d in next {
    let Some(id) = d.spec_id() else { continue };
    next_ids.insert(id);
    match prev_map.get(id) {
      None => actions.push(GroupAction::Create { id: id.to_owned(), config: d.clone() }),
      Some(o) if !deep_equal(o, d) => actions.push(GroupAction::Update { id: id.to_owned(), config: d.clone() }),
      Some(_) => {}
    }
  }
  actions.extend(prev.iter().filter_map(ConfigValue::spec_id).filter(|id| !next_ids.contains(id)).map(|id| GroupAction::Remove { id: id.to_owned() }));
  actions
}

fn decl_id(decl: &ConfigValue) -> Option<&str> {
  decl.get("id").and_then(ConfigValue::as_str)
}

fn ensure_valid(decls: &[ConfigValue]) -> Result<(), CoreError> {
  let mut counts: HashMap<&str, usize> = HashMap::with_capacity(decls.len());
  for id in decls.iter().filter_map(decl_id).filter(|s| !s.is_empty()) {
    *counts.entry(id).or_default() += 1;
  }
  let mut issues = Vec::new();
  for (i, d) in decls.iter().enumerate() {
    if d.as_object().is_none() {
      issues.push(format!("declaration must be an object (at {i})"));
    } else if let Some(msg) = match decl_id(d) {
      None | Some("") => Some(format!("id is required (at {i}.id)")),
      Some(id) if counts.get(id).copied().unwrap_or(0) > 1 => Some(format!("duplicate id {id} (at {i}.id)")),
      _ => None,
    } {
      issues.push(msg);
    }
  }
  if issues.is_empty() { Ok(()) } else { Err(CoreError::custom(format!("invalid group config: {}", issues.join("; ")))) }
}

#[derive(Default)]
struct GroupState {
  config: Vec<ConfigValue>,
  config_index: HashMap<String, usize>,
  children: HashMap<String, Fiber>,
  disposed: bool,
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
    let mut write = 0;
    for read in 0..self.config.len() {
      if !removed_slots.contains(&read) {
        if write != read {
          self.config.swap(write, read);
        }
        write += 1;
      }
    }
    self.config.truncate(write);
    self.rebuild_config_index();
  }
}

#[derive(Clone)]
pub struct Group {
  ctx: Context,
  spawner: SpecSpawner,
  state: Arc<Mutex<GroupState>>,
}

impl Group {
  pub fn new(ctx: Context, spawner: SpecSpawner) -> Self {
    Self { ctx, spawner, state: Arc::new(Mutex::new(GroupState::default())) }
  }

  pub fn component(spawner: SpecSpawner) -> Component {
    Component::with_config::<Vec<ConfigValue>, _>(move |ctx, init| {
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
    let prev = lock(&self.state).config.clone();
    let actions = diff_group(&prev, &next);
    self.apply_actions_inner(&actions, Some(next))?;
    Ok(actions)
  }

  pub fn apply_actions(&self, actions: &[GroupAction]) -> Result<(), CoreError> {
    self.apply_actions_inner(actions, None)
  }

  pub fn apply_actions_with_config(&self, actions: &[GroupAction], next_config: Vec<ConfigValue>) -> Result<(), CoreError> {
    self.apply_actions_inner(actions, Some(next_config))
  }

  fn dispose_fibers_bg(&self, fibers: Vec<Fiber>) {
    for f in fibers {
      self.ctx.spawn(Box::pin(async move {
        let _ = f.dispose().await;
      }));
    }
  }

  fn apply_actions_inner(&self, actions: &[GroupAction], next_config: Option<Vec<ConfigValue>>) -> Result<(), CoreError> {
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
            let f = spawned_iter.next().expect("pre-spawned fiber for GroupAction::Create");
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

pub(crate) type GlobalRealmMap = Arc<Mutex<HashMap<(String, String), RealmId>>>;

#[derive(Clone, Default)]
pub struct ComponentMap {
  entries: Arc<Mutex<HashMap<String, Component>>>,
}

impl ComponentMap {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn register(&self, spec: impl Into<String>, comp: Component) {
    lock(&self.entries).insert(spec.into(), comp);
  }
  pub fn get(&self, spec: &str) -> Option<Component> {
    lock(&self.entries).get(spec).cloned()
  }
  pub fn contains(&self, spec: &str) -> bool {
    lock(&self.entries).contains_key(spec)
  }
}

const FORBIDDEN_NATIVE_EXTS: &[&str] = &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"];

fn cerr(m: impl std::fmt::Display) -> CoreError {
  CoreError::custom(m.to_string())
}
fn fserr(m: impl std::fmt::Display) -> CoreError {
  CoreError::custom(format!("intercept.std:fs: {m}"))
}
pub(crate) fn strip_query_and_fragment(path: &str) -> &str {
  let s = path.split('#').next().unwrap_or(path);
  s.split('?').next().unwrap_or(s).trim()
}
fn ends_with_ci(s: &str, suf: &str) -> bool {
  s.len() >= suf.len() && s.as_bytes()[s.len() - suf.len()..].eq_ignore_ascii_case(suf.as_bytes())
}
pub fn is_native_dynamic_library(spec: &str) -> bool {
  let c = strip_query_and_fragment(spec);
  FORBIDDEN_NATIVE_EXTS.iter().any(|e| ends_with_ci(c, e))
}
pub(crate) fn is_wasm_specifier(spec: &str) -> bool {
  ends_with_ci(strip_query_and_fragment(spec), ".wasm")
}
pub(crate) fn is_decl_disabled(d: &ConfigValue) -> bool {
  matches!(d.get("disabled"), Some(ConfigValue::Bool(true)))
}
pub(crate) fn decl_name(d: &ConfigValue) -> String {
  d.get("name").and_then(ConfigValue::as_str).unwrap_or_default().to_owned()
}
pub(crate) fn extract_group_items_slice(d: &ConfigValue) -> &[ConfigValue] {
  d.get("config").and_then(ConfigValue::as_array).unwrap_or(&[])
}

fn parse_decl_inject(decl: &ConfigValue) -> Inject {
  let Some(raw) = decl.get("inject") else { return Inject::empty() };
  let mut inject = Inject::empty();
  match raw {
    ConfigValue::String(n) if !n.is_empty() => inject = inject.with_name(n.clone()),
    ConfigValue::Array(items) => {
      for n in items.iter().filter_map(ConfigValue::as_str) {
        if !n.is_empty() {
          inject = inject.with_name(n.to_owned());
        }
      }
    }
    ConfigValue::Object(entries) => {
      for (svc, raw_spec) in entries {
        if svc.is_empty() {
          continue;
        }
        match raw_spec {
          ConfigValue::Bool(false) | ConfigValue::Null => {}
          ConfigValue::Bool(true) => inject = inject.with_name(svc.clone()),
          s @ ConfigValue::Object(_) if matches!(s.get("required"), Some(ConfigValue::Bool(false))) => {}
          s @ ConfigValue::Object(_) if svc == Fs::NAME => {
            inject = match parse_fs_intercept(s) {
              Ok(ic) => inject.with_named_meta(svc.clone(), ic),
              Err(_) => inject.with_named_meta(svc.clone(), s.clone()),
            };
          }
          other => inject = inject.with_named_meta(svc.clone(), other.clone()),
        }
      }
    }
    _ => {}
  }
  inject
}

pub(crate) fn merge_component_inject(comp: &Inject, decl: Inject) -> Inject {
  if decl.names().is_empty() {
    return comp.clone();
  }
  comp.names().into_iter().fold(decl, |m, n| if m.contains(&n) { m } else { m.with_name(n) })
}

fn apply_decl_isolates(base_ctx: &Context, decl: &ConfigValue, local_realms: &mut HashMap<String, RealmId>, global_realms: &GlobalRealmMap) -> Result<Context, CoreError> {
  let entries = match decl.get("isolate") {
    None | Some(ConfigValue::Null) => return Ok(base_ctx.clone()),
    Some(ConfigValue::Object(e)) => e,
    Some(o) => return Err(cerr(format!("isolate must be object, got {}", o.kind()))),
  };
  let mut batch = Vec::with_capacity(entries.len());
  for (svc, raw_t) in entries {
    if svc.is_empty() {
      continue;
    }
    let id = match raw_t {
      ConfigValue::Null | ConfigValue::Bool(false) => continue,
      ConfigValue::Bool(true) => *local_realms.entry(svc.clone()).or_default(),
      ConfigValue::String(l) if !l.trim().is_empty() => *lock(global_realms).entry((svc.clone(), l.clone())).or_default(),
      ConfigValue::String(_) => return Err(cerr(format!("isolate.{svc} label empty"))),
      o => return Err(cerr(format!("isolate.{svc} invalid: {}", o.kind()))),
    };
    batch.push((svc.clone(), Some(id)));
  }
  Ok(base_ctx.isolate_named_batch(batch))
}

fn parse_fs_perms(val: &ConfigValue) -> Result<FsPermissionSet, CoreError> {
  let one = |tok: &str| match tok.trim().to_ascii_lowercase().as_str() {
    "read" | "r" => Ok(FsPermissionSet::READ),
    "write" | "w" => Ok(FsPermissionSet::WRITE),
    "watch" => Ok(FsPermissionSet::WATCH),
    "read_watch" | "read-watch" => Ok(FsPermissionSet::READ_WATCH),
    "rw" | "read_write" | "read-write" => Ok(FsPermissionSet::READ | FsPermissionSet::WRITE),
    "all" | "*" => Ok(FsPermissionSet::ALL),
    "none" => Ok(FsPermissionSet::NONE),
    o => Err(fserr(format!("unknown permission `{o}`"))),
  };
  match val {
    ConfigValue::Null => Ok(FsPermissionSet::ALL),
    ConfigValue::String(s) => one(s),
    ConfigValue::Array(items) => items.iter().try_fold(FsPermissionSet::NONE, |acc, it| {
      let s = it.as_str().ok_or_else(|| fserr("`permissions` must be strings"))?;
      Ok(acc | one(s)?)
    }),
    o => Err(fserr(format!("invalid permissions {}", o.kind()))),
  }
}

fn norm_fs_dir(raw: &str) -> Result<Url, CoreError> {
  let t = raw.trim();
  if t.is_empty() {
    return Err(fserr("empty path"));
  }
  let mut url = resolve_path(PathInput::from(t), None).map_err(|e| fserr(format!("invalid path `{t}`: {e}")))?;
  url.set_query(None);
  url.set_fragment(None);
  if !url.path().ends_with('/') {
    let p = format!("{}/", url.path());
    url.set_path(&p);
  }
  Ok(url)
}

pub fn parse_fs_intercept(spec: &ConfigValue) -> Result<FsIntercept, CoreError> {
  if matches!(spec, ConfigValue::Null) {
    return Ok(FsIntercept::unrestricted());
  }
  if let ConfigValue::String(root) = spec {
    let url = norm_fs_dir(root)?;
    return Ok(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url));
  }
  if spec.as_object().is_none() {
    return Err(fserr(format!("expected object/string, got {}", spec.kind())));
  }
  let norm_pfx = |raw: &str| -> Result<String, CoreError> {
    let t = raw.trim();
    if t.is_empty() || cordis_fs::is_scheme_only(t) || t.contains("://") { Ok(t.to_owned()) } else { Ok(norm_fs_dir(t)?.as_str().to_owned()) }
  };
  let get = |k, a: Option<&str>| spec.get(k).or_else(|| a.and_then(|al| spec.get(al)));
  let flag = |k, a| matches!(get(k, Some(a)), Some(ConfigValue::Bool(true)));
  let opt_s = |k, a| match get(k, a) {
    None | Some(ConfigValue::Null) => Ok(None),
    Some(ConfigValue::String(s)) => Ok(Some(s.as_str())),
    Some(o) => Err(fserr(format!("`{k}` must be string, got {}", o.kind()))),
  };
  if flag("deny_all", "denyAll") {
    return Ok(FsIntercept::deny_all());
  }
  let perms = match spec.get("permissions") {
    Some(v) => parse_fs_perms(v)?,
    None if flag("readonly", "readOnly") => FsPermissionSet::READ_WATCH,
    None => FsPermissionSet::ALL,
  };
  let (mut icpt, mut has_base) = (FsIntercept::unrestricted(), false);
  if let Some(s) = opt_s("base_url", Some("baseUrl"))? {
    icpt = icpt.with_base_url(norm_fs_dir(s)?);
    has_base = true;
  }
  if let Some(s) = opt_s("root", None)? {
    let url = norm_fs_dir(s)?;
    icpt = icpt.with_rule(url.as_str(), perms);
    if !has_base {
      icpt = icpt.with_base_url(url);
    }
  }
  if let Some(s) = opt_s("prefix", None)? {
    icpt = icpt.with_rule(norm_pfx(s)?, perms);
  }
  if let Some(s) = opt_s("scheme", None)?.map(str::trim).filter(|s| !s.is_empty()) {
    icpt = icpt.with_scheme(s, perms);
  }
  if let Some(ConfigValue::Array(items)) = spec.get("rules") {
    for item in items {
      let pfx = item.get("prefix").and_then(ConfigValue::as_str).ok_or_else(|| fserr("rule needs `prefix`"))?;
      icpt = icpt.with_rule(norm_pfx(pfx)?, item.get("permissions").map_or(Ok(perms), parse_fs_perms)?);
    }
  }
  Ok(icpt)
}

fn apply_decl_intercepts(ctx: &Context, decl: &ConfigValue) -> Result<Context, CoreError> {
  let entries = match decl.get("intercept") {
    None | Some(ConfigValue::Null) => return Ok(ctx.clone()),
    Some(ConfigValue::Object(e)) => e,
    Some(o) => return Err(cerr(format!("intercept must be object, got {}", o.kind()))),
  };
  let mut batch: Vec<(String, Arc<dyn Any + Send + Sync>)> = Vec::with_capacity(entries.len() * 2);
  for (svc, meta) in entries {
    if svc.is_empty() || matches!(meta, ConfigValue::Null) {
      continue;
    }
    if svc == Fs::NAME {
      batch.push((Fs::NAME.to_owned(), Arc::new(parse_fs_intercept(meta)?)));
    } else {
      batch.push((svc.clone(), Arc::new(meta.clone())));
      batch.push((svc.clone(), Arc::new(Some(meta.clone()))));
    }
  }
  Ok(ctx.intercept_named_batch(batch))
}

fn validate_decl_target(decl: &ConfigValue, components: &ComponentMap, anc_dis: bool) -> Result<(), HostError> {
  let name = decl_name(decl);
  if is_native_dynamic_library(&name) {
    return Err(HostError::new("NATIVE_MODULE_REJECTED", format!("native dynamic library `{name}` is forbidden")));
  }
  let dis = anc_dis || is_decl_disabled(decl);
  if name == GROUP_NAME {
    for item in extract_group_items_slice(decl) {
      validate_decl_target(item, components, dis)?;
    }
    return Ok(());
  }
  if dis || components.contains(&name) {
    return Ok(());
  }
  if is_wasm_specifier(&name) {
    #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
    return Err(HostError::new("WASM_HOST_DISABLED", format!("WASM module `{name}` requires `wasm-host`")));
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    return Ok(());
  }
  if let Some(cap) = crate::config::builtin_service_feature(&name)
    && !cap.enabled
  {
    return Err(HostError::new("FEATURE_DISABLED", format!("built-in service `{name}` is not enabled in this build; rebuild with `--features {}` or `--features full-services`", cap.feature)));
  }
  Err(HostError::new("MODULE_NOT_FOUND", format!("component `{name}` is not registered")))
}

#[derive(Clone)]
struct SpecRuntimeEnv {
  components: ComponentMap,
  global_realms: GlobalRealmMap,
  #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
  wasm: WasmSpawnerState,
}

pub fn build_spec_spawner(components: ComponentMap) -> SpecSpawner {
  build_spec_spawner_from_env(SpecRuntimeEnv {
    components,
    global_realms: Arc::new(Mutex::new(HashMap::new())),
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    wasm: WasmSpawnerState::new(None, None),
  })
}

fn build_spec_spawner_from_env(env: SpecRuntimeEnv) -> SpecSpawner {
  Arc::new(move |parent_ctx, decl| spawn_decl_fiber(parent_ctx, decl, &env))
}

fn spawn_inner(ctx: &Context, decl: &ConfigValue, env: &SpecRuntimeEnv) -> Result<Fiber, CoreError> {
  let name = decl_name(decl);
  let inner_ctx = apply_decl_intercepts(ctx, decl)?;
  let decl_inject = parse_decl_inject(decl);
  let (comp, cfg): (Component, Arc<dyn Any + Send + Sync>) = if name == GROUP_NAME {
    let items = extract_group_items_slice(decl).to_vec();
    (Group::component(build_spec_spawner_from_env(env.clone())), Arc::new(items))
  } else if let Some(comp) = env.components.get(&name) {
    (comp, Arc::new(decl.get("config").cloned().unwrap_or(ConfigValue::Null)))
  } else {
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    if is_wasm_specifier(&name) {
      return spawn_wasm_inner_fiber(&inner_ctx, decl, &name, decl_inject, &env.wasm);
    }
    return Err(cerr(format!("MODULE_NOT_FOUND: component `{name}` not registered")));
  };
  let merged = merge_component_inject(comp.inject_deps(), decl_inject);
  inner_ctx.use_component_with(comp.with_inject(merged), cfg, FiberOptions::default())
}

async fn start_inner(iso: &Context, decl: &ConfigValue, env: &SpecRuntimeEnv) -> Result<Option<Fiber>, CoreError> {
  if is_decl_disabled(decl) {
    return Ok(None);
  }
  let f = spawn_inner(iso, decl, env)?;
  f.await_active().await?;
  Ok(Some(f))
}

fn spawn_decl_fiber(parent_ctx: &Context, decl: ConfigValue, env: &SpecRuntimeEnv) -> Result<Fiber, CoreError> {
  validate_decl_target(&decl, &env.components, false).map_err(|e| cerr(format!("{}: {}", e.code, e.message)))?;
  let env = env.clone();
  let controller = Component::with_config_async::<ConfigValue, _>(move |ctx, initial_cfg| {
    let env = env.clone();
    Box::pin(async move {
      let init = (*initial_cfg).clone();
      let (base_ctx, mut realms) = (ctx.clone(), HashMap::new());
      let iso = apply_decl_isolates(&base_ctx, &init, &mut realms, &env.global_realms)?;
      let inner = start_inner(&iso, &init, &env).await?;
      let state = Arc::new(Mutex::new((init, realms, inner, false)));
      let (u_st, u_env, u_ctx) = (Arc::clone(&state), env, base_ctx);
      let _sub = ctx.fiber().on_update(move |next_cfg, _| {
        let (u_st, u_env, u_ctx) = (Arc::clone(&u_st), u_env.clone(), u_ctx.clone());
        Box::pin(async move {
          let next = (*next_cfg.downcast::<ConfigValue>().map_err(|_| cerr("spec update config type mismatch"))?).clone();
          let (old, iso) = {
            let mut st = lock(&u_st);
            if st.3 || st.0 == next {
              return Ok(());
            }
            let iso = apply_decl_isolates(&u_ctx, &next, &mut st.1, &u_env.global_realms)?;
            st.0 = next.clone();
            (st.2.take(), iso)
          };
          if let Some(prev) = old {
            let _ = prev.dispose().await;
          }
          lock(&u_st).2 = start_inner(&iso, &next, &u_env).await?;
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
  .with_name(format!("spec:{}", decl_name(&decl)));
  parent_ctx.use_component_with(controller, Arc::new(decl), FiberOptions::default())
}

// ── Include hot-reload engine ───────────────────────────────────────────────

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
}

impl Default for IncludeConfig {
  fn default() -> Self {
    Self { path: String::new(), mode: None, initial: None, patches: Vec::new(), watch: false, env: None, env_prefix: None, env_separator: DEFAULT_ENV_SEPARATOR.to_owned(), cli_overrides: Vec::new() }
  }
}

impl IncludeConfig {
  #[must_use]
  pub fn with_env(mut self, env: Arc<HashMap<String, String>>) -> Self {
    self.env = Some(env);
    self
  }
  #[must_use]
  pub fn with_env_prefix(mut self, prefix: impl Into<String>) -> Self {
    self.env_prefix = Some(prefix.into());
    self
  }
  #[must_use]
  pub fn with_env_separator(mut self, separator: impl Into<String>) -> Self {
    self.env_separator = separator.into();
    self
  }
  #[must_use]
  pub fn with_cli_overrides(mut self, cli_overrides: Vec<(String, String)>) -> Self {
    self.cli_overrides = cli_overrides;
    self
  }
}

struct StagedReconcile {
  effective_tree: Vec<ConfigValue>,
  provenance: ProvenanceMap,
  actions: Vec<GroupAction>,
}

struct StageInput<'a> {
  base_source: &'a str,
  base_items: &'a [ConfigValue],
  overlay_layers: &'a [(usize, String, Vec<ConfigValue>)],
  programmatic_patches: &'a [PatchOptions],
  env: &'a HashMap<String, String>,
  env_prefix: Option<&'a str>,
  env_separator: &'a str,
  cli_overrides: &'a [(String, String)],
  prev_effective_tree: &'a [ConfigValue],
  components: &'a ComponentMap,
}

fn stage_reconcile(input: StageInput<'_>) -> Result<StagedReconcile, IncludeError> {
  let mut provenance = ProvenanceMap::new();
  let base_prov = ValueProvenance::new(ProvenanceSource::BaseFile { path: input.base_source.to_owned() }, PRECEDENCE_BASE);
  record_decls_provenance(input.base_items, &base_prov, &mut provenance);

  let overlay_patches = if input.overlay_layers.is_empty() {
    Vec::new()
  } else {
    for (layer_idx, path, items) in input.overlay_layers {
      let prov = ValueProvenance::new(ProvenanceSource::OverlayFile { path: path.clone(), layer: *layer_idx }, PRECEDENCE_OVERLAY_BASE.saturating_add(*layer_idx as u16));
      record_decls_provenance(items, &prov, &mut provenance);
    }
    let slices: Vec<&[ConfigValue]> = input.overlay_layers.iter().map(|(_, _, items)| items.as_slice()).collect();
    overlay_layers_to_patches(input.base_items, &slices)
  };

  if !input.programmatic_patches.is_empty() {
    record_patches_provenance(input.programmatic_patches, &mut provenance);
  }

  let candidate_owned = if overlay_patches.is_empty() && input.programmatic_patches.is_empty() {
    None
  } else if overlay_patches.is_empty() {
    Some(apply_patches(input.base_items, input.programmatic_patches).data)
  } else if input.programmatic_patches.is_empty() {
    Some(apply_patches(input.base_items, &overlay_patches).data)
  } else {
    let mut combined = overlay_patches;
    combined.extend_from_slice(input.programmatic_patches);
    Some(apply_patches(input.base_items, &combined).data)
  };
  let candidate_slice = candidate_owned.as_deref().unwrap_or(input.base_items);

  let (mut interpolated, issues) = interpolate_env_items_with_provenance(candidate_slice, input.env, &[], Some(&mut provenance));
  if !issues.is_empty() {
    return Err(LoadReconcileError::EnvInterpolation(issues).into());
  }

  if let Some(prefix) = input.env_prefix.filter(|p| !p.is_empty()) {
    for (path, var) in bind_prefixed_env(&mut interpolated, input.env, prefix, input.env_separator) {
      provenance.insert(path, ValueProvenance::new(ProvenanceSource::EnvPrefixed { var }, PRECEDENCE_ENV_PREFIXED));
    }
  }

  if !input.cli_overrides.is_empty() {
    for (path, key) in bind_cli_overrides(&mut interpolated, input.cli_overrides) {
      provenance.insert(path, ValueProvenance::new(ProvenanceSource::CliOverride { key }, PRECEDENCE_CLI_OVERRIDE));
    }
  }

  let actions = diff_group(input.prev_effective_tree, &interpolated);
  for a in &actions {
    if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
      validate_decl_target(config, input.components, false)?;
    }
  }

  Ok(StagedReconcile { effective_tree: interpolated, provenance, actions })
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

struct WatchGuard {
  watcher: Arc<Watcher>,
  unsub: Option<Box<dyn FnOnce() + Send>>,
  #[cfg(not(target_arch = "wasm32"))]
  task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for WatchGuard {
  fn drop(&mut self) {
    if let Some(u) = self.unsub.take() {
      u();
    }
    self.watcher.dispose();
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(t) = self.task.take() {
      t.abort();
    }
  }
}

struct IncludeInner {
  group: Group,
  components: ComponentMap,
  #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
  wasm: WasmSpawnerState,
  effective_tree: Vec<ConfigValue>,
  provenance: ProvenanceMap,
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

impl IncludeInner {
  fn commit_staged(&mut self, staged: StagedReconcile) -> Result<(), IncludeError> {
    self.group.apply_actions_with_config(&staged.actions, staged.effective_tree.clone())?;
    self.effective_tree = staged.effective_tree;
    self.provenance = staged.provenance;
    self.revision = self.revision.wrapping_add(1);
    Ok(())
  }

  fn reconcile_locked(&mut self, base_source: &str, base_items: &[ConfigValue], overlay_layers: &[(usize, String, Vec<ConfigValue>)]) -> Result<(), IncludeError> {
    let staged = stage_reconcile(StageInput {
      base_source,
      base_items,
      overlay_layers,
      programmatic_patches: &self.programmatic_patches,
      env: self.env.as_ref(),
      env_prefix: self.env_prefix.as_deref(),
      env_separator: &self.env_separator,
      cli_overrides: &self.cli_overrides,
      prev_effective_tree: &self.effective_tree,
      components: &self.components,
    })?;
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    {
      let loader = lock(&self.wasm.loader).clone();
      validate_wasm_actions_sync(&staged.actions, self.wasm.base_dir.as_deref(), loader.as_ref(), &self.components)?;
    }
    self.commit_staged(staged)
  }
}

struct IncludeState {
  fs: Fs,
  url: Url,
  overlay_urls: [Option<Url>; 3],
  dirty_read: AtomicBool,
  #[cfg(not(target_arch = "wasm32"))]
  watch_notify: Arc<tokio::sync::Notify>,
  #[cfg(not(target_arch = "wasm32"))]
  flush_lock: tokio::sync::Mutex<()>,
  inner: Mutex<IncludeInner>,
}

impl IncludeState {
  fn file(&self, u: &Url) -> Result<FileRef, IncludeError> {
    Ok(self.fs.file(PathInput::from(u.clone()))?)
  }
}

#[derive(Clone)]
pub struct Include {
  state: Arc<IncludeState>,
}

impl Include {
  pub async fn start(ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap) -> Result<Self, IncludeError> {
    Self::start_internal(
      ctx, fs, config, components, #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
      None,
    )
    .await
  }

  #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
  pub async fn start_with_wasm_loader(
    ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: cordis_package_wasm::WasmPluginLoader, _expr_evaluator: Option<()>,
  ) -> Result<Self, IncludeError> {
    Self::start_internal(ctx, fs, config, components, Some(wasm_loader)).await
  }

  async fn start_internal(
    ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))] wasm_loader: Option<cordis_package_wasm::WasmPluginLoader>,
  ) -> Result<Self, IncludeError> {
    let url = fs.resolve(PathInput::from(config.path.as_str()))?;
    let p = url.path();
    if !(p.ends_with(".yml") || p.ends_with(".yaml") || p.ends_with(".json")) {
      return Err(IncludeError::UnsupportedExtension(p.to_owned()));
    }
    let overlay_urls = resolve_overlay_paths(p, config.mode.as_deref()).map_err(|e| IncludeError::InvalidConfig(e.to_string()))?.map(|o| {
      o.map(|path| {
        let mut u = url.clone();
        u.set_path(&path);
        u
      })
    });
    let global_realms: GlobalRealmMap = Arc::new(Mutex::new(HashMap::new()));
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    let (wasm, spawner) = {
      let base_dir = url.to_file_path().ok().and_then(|p| p.parent().map(std::path::Path::to_path_buf));
      let loader = match (wasm_loader, base_dir.as_ref()) {
        (Some(l), Some(d)) if l.module_root().is_none() => Some(l.with_module_root(d.clone())),
        (l, _) => l,
      };
      let wasm = WasmSpawnerState::new(loader, base_dir);
      let env = SpecRuntimeEnv { components: components.clone(), global_realms, wasm: wasm.clone() };
      (wasm, build_spec_spawner_from_env(env))
    };
    #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
    let spawner = build_spec_spawner_from_env(SpecRuntimeEnv { components: components.clone(), global_realms });
    let env = config.env.unwrap_or_else(|| Arc::new(std::env::vars().collect()));
    let env_separator = if config.env_separator.is_empty() { DEFAULT_ENV_SEPARATOR.to_owned() } else { config.env_separator };
    let group = Group::new(ctx, spawner);
    let include = Self {
      state: Arc::new(IncludeState {
        fs,
        url,
        overlay_urls,
        dirty_read: AtomicBool::new(false),
        #[cfg(not(target_arch = "wasm32"))]
        watch_notify: Arc::new(tokio::sync::Notify::new()),
        #[cfg(not(target_arch = "wasm32"))]
        flush_lock: tokio::sync::Mutex::new(()),
        inner: Mutex::new(IncludeInner {
          group,
          components,
          #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
          wasm,
          effective_tree: Vec::new(),
          provenance: ProvenanceMap::new(),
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
      include.setup_watch()?;
    }
    let init_res = match include.read_and_reconcile().await {
      Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => match config.initial {
        Some(decls) => lock(&include.state.inner).reconcile_locked("<initial>", &decls, &[]),
        None => Err(IncludeError::NotFound(include.state.url.as_str().to_owned())),
      },
      res => res,
    };
    if let Err(err) = init_res {
      let _ = include.dispose().await;
      return Err(err);
    }
    Ok(include)
  }

  fn setup_watch(&self) -> Result<(), IncludeError> {
    let st = &self.state;
    let names: HashSet<String> = self.watched_urls().into_iter().filter_map(|u| u.path().rsplit('/').next().filter(|s| !s.is_empty()).map(str::to_owned)).collect();
    let dir = st.url.join("./").unwrap_or_else(|_| st.url.clone());
    let filter = WatchFilter::Predicate(Arc::new(move |rel, d| !d && names.contains(rel)));
    let watcher = st.fs.watch(PathInput::from(dir), WatchOptions { filter: Some(filter), debounce_ms: None })?;
    let weak = Arc::downgrade(&self.state);
    let unsub = watcher.on_event(move |_| {
      if let Some(s) = weak.upgrade() {
        s.dirty_read.store(true, Ordering::SeqCst);
        #[cfg(not(target_arch = "wasm32"))]
        s.watch_notify.notify_one();
      }
    });
    #[cfg(not(target_arch = "wasm32"))]
    let task = {
      let (bg, notify) = (self.clone(), Arc::clone(&st.watch_notify));
      Some(tokio::spawn(async move {
        loop {
          notify.notified().await;
          if lock(&bg.state.inner).disposed {
            break;
          }
          let _ = bg.flush().await;
        }
      }))
    };
    lock(&st.inner).watch = Some(WatchGuard {
      watcher,
      unsub: Some(unsub),
      #[cfg(not(target_arch = "wasm32"))]
      task,
    });
    Ok(())
  }

  async fn read_and_reconcile(&self) -> Result<(), IncludeError> {
    let st = &self.state;
    let content = st.file(&st.url)?.text(None).await?;
    let (mut ov_texts, mut ov_digests) = (Vec::new(), [None; 3]);
    for (i, u) in st.overlay_urls.iter().enumerate() {
      let Some(url) = u else { continue };
      match st.file(url)?.text(None).await {
        Ok(t) => {
          ov_digests[i] = Some(blake3_hash(t.as_bytes()));
          ov_texts.push((i, url.as_str().to_owned(), t));
        }
        Err(e) if e.code == FsErrorCode::NotFound => {}
        Err(e) => return Err(IncludeError::Fs(e)),
      }
    }
    let digest = composite_digest(blake3_hash(content.as_bytes()), &ov_digests);
    {
      let inner = lock(&st.inner);
      if !inner.env_dirty && !inner.patches_dirty && inner.cached_digest == Some(digest) {
        return Ok(());
      }
    }
    let base_items = parse_top_level_array(st.url.as_str(), &content).map_err(LoadReconcileError::Yaml)?;
    let overlay_layers = ov_texts
      .into_iter()
      .map(|(layer_idx, path, text)| {
        let items = parse_overlay_yaml(&path, &text).map_err(LoadReconcileError::Yaml)?;
        Ok::<_, IncludeError>((layer_idx, path, items))
      })
      .collect::<Result<Vec<_>, _>>()?;

    struct StageSnapshot {
      revision: u64,
      prev_tree: Vec<ConfigValue>,
      prog_patches: Vec<PatchOptions>,
      env: Arc<HashMap<String, String>>,
      env_prefix: Option<String>,
      env_separator: String,
      cli_overrides: Vec<(String, String)>,
      components: ComponentMap,
      #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
      wasm_base_dir: Option<std::path::PathBuf>,
      #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
      wasm_loader: Option<cordis_package_wasm::WasmPluginLoader>,
    }

    let snap = {
      let inner = lock(&st.inner);
      if inner.disposed {
        return Ok(());
      }
      StageSnapshot {
        revision: inner.revision,
        prev_tree: inner.effective_tree.clone(),
        prog_patches: inner.programmatic_patches.clone(),
        env: Arc::clone(&inner.env),
        env_prefix: inner.env_prefix.clone(),
        env_separator: inner.env_separator.clone(),
        cli_overrides: inner.cli_overrides.clone(),
        components: inner.components.clone(),
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        wasm_base_dir: inner.wasm.base_dir.clone(),
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        wasm_loader: lock(&inner.wasm.loader).clone(),
      }
    };

    let staged = stage_reconcile(StageInput {
      base_source: st.url.as_str(),
      base_items: &base_items,
      overlay_layers: &overlay_layers,
      programmatic_patches: &snap.prog_patches,
      env: snap.env.as_ref(),
      env_prefix: snap.env_prefix.as_deref(),
      env_separator: &snap.env_separator,
      cli_overrides: &snap.cli_overrides,
      prev_effective_tree: &snap.prev_tree,
      components: &snap.components,
    })?;

    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    prevalidate_wasm_actions_async(staged.actions.clone(), snap.wasm_base_dir, snap.wasm_loader, snap.components).await?;

    let mut inner = lock(&st.inner);
    if inner.disposed {
      return Ok(());
    }
    if inner.revision != snap.revision {
      inner.reconcile_locked(st.url.as_str(), &base_items, &overlay_layers)?;
    } else {
      inner.commit_staged(staged)?;
    }
    inner.cached_digest = Some(digest);
    inner.env_dirty = false;
    inner.patches_dirty = false;
    let _ = inner.ledger.append_postcard("include.read", &(st.url.as_str(), digest));
    Ok(())
  }

  pub fn url(&self) -> &Url {
    &self.state.url
  }
  pub fn watched_urls(&self) -> Vec<Url> {
    std::iter::once(&self.state.url).chain(self.state.overlay_urls.iter().flatten()).cloned().collect()
  }
  pub fn has_pending_read(&self) -> bool {
    self.state.dirty_read.load(Ordering::SeqCst)
  }
  pub fn effective_tree(&self) -> Vec<ConfigValue> {
    lock(&self.state.inner).effective_tree.clone()
  }
  pub fn provenance(&self, path: &str) -> Option<ValueProvenance> {
    lock(&self.state.inner).provenance.get(path).cloned()
  }
  pub fn provenance_snapshot(&self) -> ProvenanceSnapshot {
    snapshot_provenance(&lock(&self.state.inner).provenance)
  }
  pub fn revision(&self) -> u64 {
    lock(&self.state.inner).revision
  }
  pub fn children(&self) -> Vec<(String, Fiber)> {
    lock(&self.state.inner).group.children()
  }
  #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
  pub fn wasm_plugins(&self) -> WasmPluginTable {
    lock(&self.state.inner).wasm.plugins.clone()
  }
  pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
    lock(&self.state.inner).ledger.verify()
  }
  pub fn ledger_snapshot(&self) -> IntegrityLedger {
    lock(&self.state.inner).ledger.clone()
  }
  pub async fn refresh(&self) -> Result<(), IncludeError> {
    self.state.dirty_read.store(true, Ordering::SeqCst);
    self.flush().await
  }
  pub async fn refresh_with_env(&self, env: Arc<HashMap<String, String>>) -> Result<(), IncludeError> {
    {
      let mut i = lock(&self.state.inner);
      i.env = env;
      i.env_dirty = true;
      i.revision = i.revision.wrapping_add(1);
    }
    self.refresh().await
  }
  pub async fn refresh_with_patches(&self, patches: Vec<PatchOptions>) -> Result<(), IncludeError> {
    {
      let mut i = lock(&self.state.inner);
      i.programmatic_patches = patches;
      i.patches_dirty = true;
      i.revision = i.revision.wrapping_add(1);
    }
    self.refresh().await
  }
  pub async fn flush(&self) -> Result<(), IncludeError> {
    #[cfg(not(target_arch = "wasm32"))]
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
    let group = {
      let mut i = lock(&self.state.inner);
      if i.disposed {
        return Ok(());
      }
      (i.disposed, i.watch) = (true, None);
      i.group.clone()
    };
    group.dispose().await;
    Ok(())
  }
}

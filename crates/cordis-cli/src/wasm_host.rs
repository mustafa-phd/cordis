#[cfg(feature = "template")]
use crate::env::validate_rel_path;
use crate::{MAX_EVAL_DEPTH, MAX_MANIFEST_FILE_BYTES, ensure, include::merge_component_inject};
use cordis_core::{Component as CoreComponent, CoreError, Inject, lock::lock};
use cordis_fs::{ConfineError, FsIntercept, FsPermissionSet, PathInput, canonicalize_confined, has_traversal_or_abs, parent_dir_or_dot, resolve_path};
use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
use cordis_logger::{LoggerIntercept, LoggerLevel};
use cordis_package_wasm::{
  VerifiedWasmBundle, WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmHostError, WasmManifestLimits, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceProfile,
  WasmSignedEnvelope, WasmWasiPolicy, WireConfigValue, decode_and_validate_sidecar, decode_wasm_envelope, is_wasm_path, load_wasm_sidecar_manifest_confined, parse_blake3_hex,
  read_confined_wasm_bundle, read_confined_wasm_bundle_if_signed, read_confined_wasm_sidecars, verify_wasm_envelope, wasm_policy::strip_query_and_fragment,
};
use cordis_spec::{SchemaType, value::ConfigValue};
#[cfg(feature = "template")]
use cordis_template::TemplateInterceptMeta;
use serde::Deserialize;
use std::{
  collections::{HashMap, HashSet},
  path::{Component, Path, PathBuf},
  sync::{
    Arc, LazyLock, Mutex,
    atomic::{AtomicU64, Ordering},
  },
};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclarativeWasiHttpRoute {
  pub method: String,
  pub path: String,
  pub max_body_bytes: usize,
}
#[derive(Clone)]
pub struct WasmDeclReloadContext {
  pub decl: ConfigValue,
  pub preloaded_manifest: Option<WasmPluginManifest>,
  pub decl_inject: Inject,
  pub base_dir: Option<PathBuf>,
  pub http_routes: Vec<DeclarativeWasiHttpRoute>,
  pub cli_inject: Arc<[String]>,
}
#[derive(Clone)]
pub struct ActiveWasmPlugin {
  pub path: PathBuf,
  pub component: CoreComponent,
  pub manifest: Arc<WasmPluginManifest>,
  pub observer: WasmPluginObserver,
  pub digest: Blake3Hash,
  pub signer_key_id: Option<Blake3Hash>,
  pub reload_context: Option<WasmDeclReloadContext>,
}

#[derive(Default)]
struct TableInner {
  by_path: HashMap<PathBuf, (ActiveWasmPlugin, usize)>,
  by_fiber: HashMap<u64, PathBuf>,
  ledger: IntegrityLedger,
}
#[derive(Clone, Default)]
pub struct WasmPluginTable {
  inner: Arc<Mutex<TableInner>>,
}
#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct DeclManifestOverlay {
  inject: Option<InjectSpec>,
  #[serde(alias = "allowed_events", alias = "allowedEvents")]
  events: Option<StringOrVec>,
  #[serde(alias = "allowedOutboundHosts")]
  allowed_outbound_hosts: Option<StringOrVec>,
  #[serde(alias = "allowedEnv")]
  allowed_env: Option<StringOrVec>,
  #[serde(alias = "allowedKvStores")]
  allowed_kv_stores: Option<StringOrVec>,
  #[serde(alias = "allowedVariables")]
  allowed_variables: Option<StringOrVec>,
  #[serde(alias = "allowedProvides")]
  allowed_provides: Option<StringOrVec>,
  #[serde(alias = "maxProvidedServices")]
  max_provided_services: Option<usize>,
  #[serde(alias = "fsRoot")]
  fs_root: Option<String>,
  profile: Option<String>,
  signature: Option<WasmSignedEnvelope>,
  #[serde(alias = "expected_blake3")]
  blake3: Option<String>,
}
#[derive(Clone)]
pub struct WasmSpawnerState {
  pub loader: Arc<tokio::sync::OnceCell<WasmPluginLoader>>,
  profile: WasmResourceProfile,
  pub plugins: WasmPluginTable,
  pub base_dir: Option<PathBuf>,
  pub preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>,
  pub cli_inject: Arc<[String]>,
  pub active_revision: Arc<AtomicU64>,
  pub prevalidated: PrevalidatedWasmMap,
  pub verified_boot: VerifiedBootWasmMap,
}
#[derive(Deserialize)]
struct FsRuleSpec {
  prefix: String,
  #[serde(default)]
  permissions: Option<FsPermsSpec>,
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct FsInterceptObjectSpec {
  #[serde(alias = "denyAll", alias = "deny")]
  deny_all: Option<bool>,
  #[serde(alias = "readOnly", alias = "read_only")]
  readonly: Option<bool>,
  permissions: Option<FsPermsSpec>,
  #[serde(alias = "baseUrl")]
  base_url: Option<String>,
  root: Option<String>,
  prefix: Option<String>,
  scheme: Option<String>,
  rules: Option<Vec<FsRuleSpec>>,
}
#[derive(Default)]
struct PluginCeilingAcc {
  inject: HashSet<String>,
  events: HashSet<String>,
  outbound_hosts: HashSet<String>,
  env: HashSet<String>,
  kv_stores: HashSet<String>,
  variables: HashSet<String>,
  provides: HashSet<String>,
}

#[derive(Clone, Copy)]
enum F {
  Str,
  Bool,
  AnyObj,
  StrArr,
  StrOrArr,
  Inject,
  Enum(&'static [&'static str]),
}
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum StringOrVec {
  One(String),
  Many(Vec<String>),
}
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum InjectMapVal {
  Bool(bool),
  Null,
  Other(serde::de::IgnoredAny),
}
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum InjectSpec {
  List(StringOrVec),
  Map(HashMap<String, InjectMapVal>),
}
#[derive(Deserialize)]
#[serde(untagged)]
enum FsPermsSpec {
  Null(()),
  One(String),
  Many(Vec<String>),
}
#[derive(Deserialize)]
#[serde(untagged)]
enum FsInterceptSpec {
  Null(()),
  Root(String),
  Obj(FsInterceptObjectSpec),
}

pub(crate) fn normalize_wasm_specifier(spec: &str) -> &str {
  strip_query_and_fragment(spec).trim()
}
fn wasm_stem(spec: &str) -> Option<&str> {
  Path::new(normalize_wasm_specifier(spec)).file_stem().and_then(|s| s.to_str()).map(str::trim).filter(|s| !s.is_empty())
}
pub fn parse_decl_wasm_manifest(decl: &ConfigValue) -> Result<WasmPluginManifest, CoreError> {
  resolve_decl_wasm_manifest_with_sidecar(decl, None, false, None)
}
pub fn config_value_to_wire(value: &ConfigValue) -> Result<WireConfigValue, CoreError> {
  convert_config_value(value, 0)
}
pub fn validate_decl_wasm_config(spec: &str, cfg: Option<&ConfigValue>, schema: &WasmConfigSchema) -> Result<(), CoreError> {
  schema.validate_config_value(spec, cfg).map_err(|e| merr(spec, e))
}
fn herr(c: &'static str, m: impl std::fmt::Display) -> (&'static str, String) {
  (c, m.to_string())
}
pub(crate) fn decl_name(decl: &ConfigValue) -> &str {
  decl.get("name").and_then(ConfigValue::as_str).unwrap_or("")
}
pub(crate) fn cerr(m: impl std::fmt::Display) -> CoreError {
  CoreError::custom(m.to_string())
}
fn merr(s: &str, m: impl std::fmt::Display) -> CoreError {
  CoreError::custom(format!("invalid wasm manifest for `{s}`: {m}"))
}
fn fserr(m: impl std::fmt::Display) -> CoreError {
  CoreError::custom(format!("invalid intercept.fs: {m}"))
}
fn deny_with_base(base: Option<Url>) -> FsIntercept {
  base.map_or_else(FsIntercept::deny_all, |u| FsIntercept::deny_all().with_base_url(u))
}
fn canonical_http_method(raw: &str) -> Option<&'static str> {
  const M: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "ALL"];
  if raw == "*" { Some("ALL") } else { M.iter().copied().find(|m| raw.eq_ignore_ascii_case(m)) }
}

fn strip_under_base<'a>(wasm_path: &'a Path, canon: &Path, raw_base: Option<&Path>) -> &'a Path {
  if wasm_path.is_absolute() { wasm_path.strip_prefix(canon).or_else(|_| raw_base.map_or(Err(()), |b| wasm_path.strip_prefix(b).map_err(|_| ()))).unwrap_or(wasm_path) } else { wasm_path }
}
fn confine_sidecar_with_canon<'a>(wasm_path: &'a Path, base_dir: Option<&Path>, canon_base: Option<&Path>, fallback_parent: bool) -> Result<(Option<PathBuf>, &'a Path), String> {
  if let Some(canon) = canon_base {
    return Ok((Some(canon.to_path_buf()), strip_under_base(wasm_path, canon, base_dir)));
  }
  match base_dir {
    Some(b) => {
      let canon = std::fs::canonicalize(b).map_err(|e| format!("failed to canonicalize wasm sidecar base directory {}: {e}", b.display()))?;
      Ok((Some(canon.clone()), strip_under_base(wasm_path, &canon, Some(b))))
    }
    None if fallback_parent => {
      let parent = parent_dir_or_dot(wasm_path);
      let canon = std::fs::canonicalize(parent).map_err(|e| format!("failed to canonicalize wasm sidecar directory {}: {e}", parent.display()))?;
      let name = wasm_path.file_name().ok_or_else(|| format!("wasm path {} has no file name", wasm_path.display()))?;
      Ok((Some(canon), Path::new(name)))
    }
    None => Ok((None, wasm_path)),
  }
}
pub(crate) fn confine_sidecar_target<'a>(wasm_path: &'a Path, base_dir: Option<&Path>, fallback_parent: bool) -> Result<(Option<PathBuf>, &'a Path), String> {
  confine_sidecar_with_canon(wasm_path, base_dir, None, fallback_parent)
}
pub(crate) fn decode_optional_sidecar(manifest_path: Option<&Path>, manifest_bytes: Option<&[u8]>) -> Result<Option<(PathBuf, WasmPluginManifest)>, String> {
  manifest_path.zip(manifest_bytes).map(|(p, b)| Ok((p.to_path_buf(), decode_and_validate_sidecar(b, p).map_err(|e| e.to_string())?))).transpose()
}
pub(crate) fn read_confined_wasm_bundle_with_canon(
  wasm_path: &Path, base_dir: Option<&Path>, canon_base: Option<&Path>, fallback_parent: bool, max_wasm_bytes: usize,
) -> Result<cordis_package_wasm::ConfinedWasmBundle, WasmHostError> {
  let (canon_base, target) = confine_sidecar_with_canon(wasm_path, base_dir, canon_base, fallback_parent).map_err(WasmHostError::CapabilityDenied)?;
  read_confined_wasm_bundle(target, canon_base.as_deref(), max_wasm_bytes, crate::MAX_SIGNATURE_FILE_BYTES, MAX_MANIFEST_FILE_BYTES)
}
pub fn load_confined_sidecar_manifest(wasm_path: &Path, base_dir: Option<&Path>) -> Result<Option<(PathBuf, WasmPluginManifest)>, String> {
  let (base, target) = confine_sidecar_target(wasm_path, base_dir, true)?;
  load_wasm_sidecar_manifest_confined(target, base.as_deref(), MAX_MANIFEST_FILE_BYTES).map_err(|e| e.to_string())
}
pub(crate) fn validate_confined_wasm_specifier_with_canon<'a>(base: &Path, canon_base: Option<&Path>, spec: &'a str) -> Result<(&'a str, PathBuf), String> {
  let clean = normalize_wasm_specifier(spec);
  let p = Path::new(clean);
  ensure(!(clean.is_empty() || clean.contains('\0') || (clean.len() >= 5 && clean[..5].eq_ignore_ascii_case("file:"))), || format!("wasm `{spec}` must be relative to {}", base.display()))?;
  let rel_candidate = if p.is_absolute() {
    if let Ok(r) = p.strip_prefix(base) {
      r.to_path_buf()
    } else if let Some(r) = canon_base.and_then(|cb| p.strip_prefix(cb).ok()).map(Path::to_path_buf) {
      r
    } else if canon_base.is_none()
      && let Some(r) = std::fs::canonicalize(base).ok().and_then(|cb| p.strip_prefix(&cb).ok().map(Path::to_path_buf))
    {
      r
    } else {
      return Err(format!("wasm `{spec}` escapes {}", base.display()));
    }
  } else {
    ensure(!has_traversal_or_abs(p), || format!("wasm `{spec}` escapes {}", base.display()))?;
    p.to_path_buf()
  };
  let rel = cordis_fs::normalize_confined_rel_path(&rel_candidate).filter(|r| !r.as_os_str().is_empty()).ok_or_else(|| format!("wasm `{spec}` escapes {}", base.display()))?;
  ensure(rel.components().any(|c| matches!(c, Component::Normal(_))), || format!("wasm `{spec}` has no file component"))?;
  Ok((clean, rel))
}
pub(crate) fn check_confined_wasm_file(base: &Path, spec: &str) -> Result<(), (&'static str, String)> {
  let canon_base = std::fs::canonicalize(base).map_err(|e| ("wasm_confinement", format!("canonicalize {}: {e}", base.display())))?;
  let (_, rel) = validate_confined_wasm_specifier_with_canon(base, Some(&canon_base), spec).map_err(|m| ("wasm_confinement", m))?;
  let anchor = cordis_fs::open_dir_nofollow(&canon_base).map_err(|e| ("wasm_confinement", format!("failed to open wasm base directory {}: {e}", canon_base.display())))?;
  let display = canon_base.join(&rel);
  match cordis_fs::open_file_nofollow_in_dir(&anchor, &rel, cordis_fs::SafeOpenOptions::read_only()) {
    Ok(file) if file.metadata().is_ok_and(|m| m.is_file()) => Ok(()),
    Ok(_) => Err(("missing_file", format!("extra WASM plugin not found: {}", display.display()))),
    Err(e) if cordis_fs::is_symlink_io_error(&e, &anchor, &rel) => {
      Err(("wasm_confinement", format!("symlink rejected for wasm module {} within base directory {}: {e}", display.display(), canon_base.display())))
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(("missing_file", format!("extra WASM plugin not found: {}", display.display()))),
    Err(e) => Err(("wasm_confinement", format!("failed to access wasm `{spec}`: {e}"))),
  }
}
type DiskSidecarAndSig = (Option<(PathBuf, WasmPluginManifest)>, Option<PathBuf>);
fn probe_confined_sidecars(wasm_path: &Path, base_dir: Option<&Path>, canon_base: Option<&Path>) -> Result<DiskSidecarAndSig, String> {
  let (base, target) = confine_sidecar_with_canon(wasm_path, base_dir, canon_base, true)?;
  let sidecars = read_confined_wasm_sidecars(target, base.as_deref(), crate::MAX_SIGNATURE_FILE_BYTES, MAX_MANIFEST_FILE_BYTES).map_err(|e| e.to_string())?;
  Ok((decode_optional_sidecar(sidecars.manifest_path.as_deref(), sidecars.manifest_bytes.as_deref())?, sidecars.sig_path))
}
impl F {
  fn ty(self) -> SchemaType {
    let s = SchemaType::string;
    let sa = || SchemaType::array(s()).build();
    match self {
      Self::Str => s(),
      Self::Bool => SchemaType::Boolean,
      Self::AnyObj => SchemaType::object().lenient().build(),
      Self::StrArr => sa(),
      Self::StrOrArr => SchemaType::Union { variants: vec![s(), sa()] },
      Self::Inject => SchemaType::Union { variants: vec![s(), sa(), SchemaType::object().lenient().build()] },
      Self::Enum(vs) => SchemaType::one_of(vs.iter().copied()),
    }
  }
}
/// Static, target-independent [`SchemaType`] for declarative `.wasm` manifest fields.
pub fn decl_wasm_manifest_schema() -> &'static SchemaType {
  cordis_package_wasm::decl_wasm_manifest_schema()
}
#[cfg(feature = "template")]
fn template_service_config_schema() -> &'static SchemaType {
  static SCHEMA: LazyLock<SchemaType> = LazyLock::new(|| {
    let s1 = || SchemaType::String { min_len: Some(1), max_len: None, one_of: None, format: None };
    let det = SchemaType::object()
      .field("template", s1(), true)
      .with_description("Relative template path to render")
      .field("stream", SchemaType::Boolean, false)
      .with_description("Enable streaming HTML responses")
      .build();
    let item = SchemaType::object()
      .field("path", s1(), true)
      .with_description("HTTP route path starting with `/`")
      .field("template", s1(), true)
      .with_description("Relative template path to render")
      .field("stream", SchemaType::Boolean, false)
      .with_description("Enable streaming HTML responses")
      .build();
    let routes = SchemaType::Union { variants: vec![SchemaType::map(SchemaType::Union { variants: vec![s1(), det] }), SchemaType::array(item).build()] };
    let cli = SchemaType::object()
      .field("dir", s1(), false)
      .with_description("Relative directory under project root to preload and watch templates")
      .field("root", s1(), false)
      .with_description("Alias for `dir`")
      .field("routes", routes, false)
      .with_description("Declarative HTTP routes mapped to templates (map or list form)")
      .build();
    cordis_template::config_schema().clone().merge(cli)
  });
  &SCHEMA
}
pub fn builtin_config_schema(service: Option<&str>) -> Result<(&'static SchemaType, &'static str, &'static str), String> {
  let s = builtin_schemas();
  match service {
    None => Ok((&s[0], "cordis.yml", "Cordis application configuration schema")),
    Some("@cordisjs/env" | "env") => Ok((&s[1], "@cordisjs/env", "Cordis environment service configuration")),
    #[cfg(feature = "server")]
    Some("@cordisjs/server" | "server") => Ok((cordis_server::config_schema(), "@cordisjs/server", "Cordis HTTP server service configuration")),
    #[cfg(feature = "http")]
    Some("@cordisjs/http" | "http") => Ok((cordis_http::config_schema(), "@cordisjs/http", "Cordis HTTP client service configuration")),
    #[cfg(feature = "template")]
    Some("@cordisjs/template" | "template") => Ok((template_service_config_schema(), "@cordisjs/template", "Cordis template service configuration")),
    Some("wasm-manifest" | "manifest") => Ok((decl_wasm_manifest_schema(), "wasm-manifest", "Declarative WASM plugin manifest configuration")),
    Some(other) => Err(format!("unknown service `{other}` for schema export")),
  }
}
// ── Declarative manifest parsing & config lowering ──────────────────────
impl StringOrVec {
  fn into_set(self) -> HashSet<String> {
    let items = match self {
      Self::One(s) => vec![s],
      Self::Many(v) => v,
    };
    items.into_iter().filter_map(|s| (!s.trim().is_empty()).then(|| s.trim().to_owned())).collect()
  }
}
impl InjectSpec {
  fn into_set(self) -> HashSet<String> {
    let norm = |s: String| if s == "template" { "std:template".to_owned() } else { s };
    match self {
      Self::List(l) => l.into_set().into_iter().map(norm).collect(),
      Self::Map(m) => {
        m.into_iter().filter(|(_, v)| !matches!(v, InjectMapVal::Bool(false) | InjectMapVal::Null)).filter_map(|(k, _)| (!k.trim().is_empty()).then(|| norm(k.trim().to_owned()))).collect()
      }
    }
  }
}
impl TableInner {
  fn evict(&mut self, path: &Path) -> Option<ActiveWasmPlugin> {
    if let Some((_, refs)) = self.by_path.get_mut(path)
      && *refs > 1
    {
      *refs -= 1;
      return None;
    }
    let (p, _) = self.by_path.remove(path)?;
    let _ = self.ledger.append_postcard("include.wasm.unload", &(p.path.to_string_lossy().into_owned(), p.digest));
    Some(p)
  }
}
impl WasmPluginTable {
  pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
    lock(&self.inner).ledger.verify()
  }
  pub fn all(&self) -> Vec<ActiveWasmPlugin> {
    lock(&self.inner).by_path.values().map(|(p, _)| p.clone()).collect()
  }
  pub(crate) fn ledger_snapshot(&self) -> IntegrityLedger {
    lock(&self.inner).ledger.clone()
  }
  pub fn get(&self, path: &Path) -> Option<ActiveWasmPlugin> {
    lock(&self.inner).by_path.get(path).map(|(p, _)| p.clone()).or_else(|| lock(&self.inner).by_path.get(&std::fs::canonicalize(path).ok()?).map(|(p, _)| p.clone()))
  }
  fn remove_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
    let mut st = lock(&self.inner);
    let p = st.by_fiber.remove(&fiber_id)?;
    st.evict(&p)
  }
  fn record_for_fiber(&self, fiber_id: u64, plugin: ActiveWasmPlugin) {
    let mut st = lock(&self.inner);
    let path = plugin.path.clone();
    let _ = st.ledger.append_postcard("include.wasm.load", &(path.to_string_lossy().into_owned(), plugin.digest, plugin.signer_key_id));
    if let Some(prev) = st.by_fiber.insert(fiber_id, path.clone()) {
      if prev == path
        && let Some((slot, _)) = st.by_path.get_mut(&path)
      {
        *slot = plugin;
        return;
      }
      st.evict(&prev);
    }
    st.by_path.entry(path).and_modify(|(slot, refs)| _ = (*slot = plugin.clone(), *refs += 1)).or_insert((plugin, 1));
  }
}
type PrevalidatedWasmMap = Arc<Mutex<HashMap<(Vec<String>, Option<String>, String), (u64, PathBuf, WasmPluginManifest)>>>;
type VerifiedBootWasmMap = Arc<Mutex<HashMap<PathBuf, VerifiedWasmBundle>>>;
impl WasmSpawnerState {
  pub fn new(loader: Option<WasmPluginLoader>, base_dir: Option<PathBuf>, preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>) -> Self {
    Self {
      loader: Arc::new(loader.map_or_else(tokio::sync::OnceCell::new, tokio::sync::OnceCell::from)),
      profile: WasmResourceProfile::Minimal,
      plugins: WasmPluginTable::default(),
      base_dir,
      preloaded_manifests,
      cli_inject: Arc::from([]),
      active_revision: Arc::new(AtomicU64::new(0)),
      prevalidated: Default::default(),
      verified_boot: Default::default(),
    }
  }
  pub(crate) fn with_boot_state(mut self, cli_inject: Vec<String>, verified: HashMap<PathBuf, VerifiedWasmBundle>) -> Self {
    self.cli_inject = Arc::from(cli_inject);
    *lock(&self.verified_boot) = verified;
    self
  }
  pub async fn ensure_loader_async(&self) -> Result<WasmPluginLoader, CoreError> {
    let profile = self.profile;
    self
      .loader
      .get_or_try_init(|| async move {
        crate::blocking(move || WasmPluginLoader::with_profile(profile).map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}"))), |e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}"))).await
      })
      .await
      .cloned()
  }
  pub fn loader(&self) -> Result<WasmPluginLoader, CoreError> {
    if let Some(l) = self.loader.get() {
      return Ok(l.clone());
    }
    let _ = self.loader.set(WasmPluginLoader::with_profile(self.profile).map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))?);
    self.loader.get().cloned().ok_or_else(|| cerr("WASM_LOADER_INIT_FAILED: loader cell empty"))
  }
}
#[doc(hidden)]
pub fn resolve_wasm_manifest_for_path(
  path: &Path, name: &str, decl: &ConfigValue, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded: Option<&WasmPluginManifest>, cli_inject: &[String],
) -> Result<WasmPluginManifest, (&'static str, String)> {
  resolve_wasm_manifest_with_sidecar_override(path, name, decl, &WasmManifestResolveCtx { base_dir, canon_base: None, loader, preloaded, verified_sidecar: None, cli_inject })
}
impl FsPermsSpec {
  fn into_perms(self) -> Result<FsPermissionSet, CoreError> {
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
    match self {
      Self::Null(()) => Ok(FsPermissionSet::ALL),
      Self::One(s) => one(&s),
      Self::Many(items) => items.iter().try_fold(FsPermissionSet::NONE, |acc, s| Ok(acc | one(s)?)),
    }
  }
}
pub fn parse_fs_intercept(spec: &ConfigValue) -> Result<FsIntercept, CoreError> {
  let obj = match crate::config::deserialize_config_value::<FsInterceptSpec>(spec, false, false).map_err(|e| fserr(e.to_string()))? {
    FsInterceptSpec::Null(()) => return Ok(FsIntercept::unrestricted()),
    FsInterceptSpec::Root(root) => {
      let url = norm_fs_dir(&root)?;
      return Ok(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url));
    }
    FsInterceptSpec::Obj(obj) => obj,
  };
  let base_url = obj.base_url.as_deref().map(norm_fs_dir).transpose()?;
  if obj.deny_all == Some(true) {
    return Ok(deny_with_base(base_url));
  }
  let norm_pfx = |raw: &str| -> Result<String, CoreError> {
    let t = raw.trim();
    if t.is_empty() || cordis_fs::is_scheme_only(t) || t.contains("://") { Ok(t.to_owned()) } else { Ok(norm_fs_dir(t)?.as_str().to_owned()) }
  };
  let has_explicit_perms = obj.permissions.is_some() || obj.readonly == Some(true);
  let perms = match obj.permissions {
    Some(p) => p.into_perms()?,
    None if obj.readonly == Some(true) => FsPermissionSet::READ_WATCH,
    None => FsPermissionSet::ALL,
  };
  let (mut icpt, has_base) = (base_url.map_or_else(FsIntercept::unrestricted, |u| FsIntercept::unrestricted().with_base_url(u)), obj.base_url.is_some());
  if let Some(s) = obj.root {
    let url = norm_fs_dir(&s)?;
    icpt = icpt.with_rule(url.as_str(), perms);
    icpt = if has_base { icpt } else { icpt.with_base_url(url) };
  }
  icpt = if let Some(s) = obj.prefix { icpt.with_rule(norm_pfx(&s)?, perms) } else { icpt };
  icpt = if let Some(s) = obj.scheme.as_deref().map(str::trim).filter(|s| !s.is_empty()) { icpt.with_scheme(s, perms) } else { icpt };
  let has_explicit_rules = obj.rules.is_some();
  for rule in obj.rules.unwrap_or_default() {
    icpt = icpt.with_rule(norm_pfx(&rule.prefix)?, rule.permissions.map_or(Ok(perms), FsPermsSpec::into_perms)?);
  }
  if icpt.is_unrestricted() {
    if has_explicit_rules || (has_explicit_perms && perms.is_empty()) {
      return Ok(deny_with_base(icpt.base_url().cloned()));
    }
    icpt = if has_explicit_perms { icpt.with_rule("", perms) } else { icpt };
  }
  Ok(icpt)
}
#[cfg(all(feature = "runtime", feature = "template", not(target_arch = "wasm32")))]
pub fn parse_template_intercept(spec: &ConfigValue) -> Result<TemplateInterceptMeta, CoreError> {
  #[derive(Deserialize)]
  #[serde(deny_unknown_fields)]
  struct TplObj {
    namespace: Option<String>,
    required: Option<bool>,
  }
  let tplerr = |m: &dyn std::fmt::Display| CoreError::custom(format!("invalid intercept.template: {m}"));
  let raw = match spec {
    ConfigValue::String(ns) => ns.clone(),
    ConfigValue::Object(_) => {
      let o: TplObj = crate::config::deserialize_config_value(spec, false, false).map_err(|e| tplerr(&e))?;
      match (o.namespace, o.required) {
        (Some(ns), _) => ns,
        (None, Some(_)) => return Ok(TemplateInterceptMeta { namespace: None }),
        (None, None) => return Err(tplerr(&"namespace must be a non-empty string")),
      }
    }
    _ => return Err(tplerr(&format!("expected string or object, got {}", spec.kind()))),
  };
  let ns = raw.trim();
  ensure(!ns.is_empty(), || tplerr(&"namespace must not be empty"))?;
  validate_rel_path(ns, "namespace").map_err(|e| tplerr(&e))?;
  ensure(Path::new(ns).components().any(|c| matches!(c, Component::Normal(_))), || tplerr(&"invalid namespace path"))?;
  Ok(TemplateInterceptMeta { namespace: Some(ns.to_owned()) })
}
pub fn parse_logger_intercept(spec: &ConfigValue) -> Result<LoggerIntercept, CoreError> {
  #[derive(Deserialize)]
  #[serde(untagged)]
  enum LevelSpec {
    Num(u8),
    Name(String),
  }
  #[derive(Deserialize)]
  #[serde(deny_unknown_fields)]
  struct LoggerObj {
    name: Option<String>,
    level: Option<LevelSpec>,
    required: Option<bool>,
  }
  let logerr = |m: &dyn std::fmt::Display| CoreError::custom(format!("invalid intercept.logger: {m}"));
  match spec {
    ConfigValue::String(name) => {
      let trimmed = name.trim();
      ensure(!trimmed.is_empty(), || logerr(&"name must not be empty"))?;
      Ok(LoggerIntercept { name: Some(trimmed.to_owned()), level: None })
    }
    ConfigValue::Object(_) => {
      let o: LoggerObj = crate::config::deserialize_config_value(spec, false, false).map_err(|e| logerr(&e))?;
      let _ = o.required;
      let name = match o.name {
        Some(n) => {
          let trimmed = n.trim();
          ensure(!trimmed.is_empty(), || logerr(&"name must not be empty"))?;
          Some(trimmed.to_owned())
        }
        None => None,
      };
      let level = match o.level {
        Some(LevelSpec::Num(n)) => Some(n),
        Some(LevelSpec::Name(s)) => Some(LoggerLevel::parse(&s).ok_or_else(|| logerr(&format!("unknown log level `{s}`")))?.as_u8()),
        None => None,
      };
      Ok(LoggerIntercept { name, level })
    }
    _ => Err(logerr(&format!("expected string or object, got {}", spec.kind()))),
  }
}
pub fn load_wasm_manifest_file(path: &Path) -> Result<WasmPluginManifest, String> {
  let b = cordis_fs::read_bounded_bytes(path, MAX_MANIFEST_FILE_BYTES).map_err(|e| format!("read manifest {}: {e}", path.display()))?;
  let ext = path.extension().and_then(|e| e.to_str());
  let (is_json, is_yaml) = (ext.is_some_and(|e| e.eq_ignore_ascii_case("json")), ext.is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml")));
  let m: WasmPluginManifest = if is_json {
    #[cfg(not(feature = "json"))]
    return Err(format!("JSON manifest {} requires the `json` feature", path.display()));
    #[cfg(feature = "json")]
    serde_json::from_slice(&b).map_err(|e| format!("invalid JSON manifest {}: {e}", path.display()))?
  } else if is_yaml {
    let doc = crate::yaml::parse_yaml(std::str::from_utf8(&b).map_err(|e| format!("invalid UTF-8 in YAML manifest {}: {e}", path.display()))?);
    ensure(doc.errors.is_empty(), || format!("invalid YAML manifest {}: {}", path.display(), doc.errors.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")))?;
    crate::config::deserialize_config_value(&doc.value, false, false).map_err(|e| format!("invalid YAML manifest {}: {e}", path.display()))?
  } else {
    cordis_package_wasm::decode_postcard(&b).map_err(|e| format!("invalid postcard manifest {}: {e}", path.display()))?
  };
  m.validate().map_err(|e| format!("invalid manifest {}: {e}", path.display()))?;
  Ok(m)
}
impl PluginCeilingAcc {
  fn merge_manifest(&mut self, m: &WasmPluginManifest) {
    for (dst, src) in [
      (&mut self.inject, &m.inject),
      (&mut self.events, &m.allowed_events),
      (&mut self.outbound_hosts, &m.allowed_outbound_hosts),
      (&mut self.env, &m.allowed_env),
      (&mut self.kv_stores, &m.allowed_kv_stores),
      (&mut self.variables, &m.allowed_variables),
      (&mut self.provides, &m.allowed_provides),
    ] {
      dst.extend(src.iter().cloned());
    }
  }
  fn into_capability_set(mut self, env_allow: &HashSet<&str>) -> Result<cordis_package_wasm::WasmCapabilitySet, String> {
    self.env.retain(|k| env_allow.contains(k.as_str()));
    let caps = cordis_package_wasm::WasmCapabilitySet::deny_all()
      .with_allowed_inject(self.inject)
      .with_allowed_events(self.events)
      .with_allowed_env(self.env)
      .with_allowed_kv_stores(self.kv_stores)
      .with_allowed_variables(self.variables)
      .with_allowed_provides(self.provides);
    if self.outbound_hosts.is_empty() { Ok(caps) } else { caps.with_allowed_outbound_hosts(self.outbound_hosts).map_err(|e| e.to_string()) }
  }
}
pub fn resolve_worker_wasm_capabilities(
  wasm_inject: &[String], env_allow_list: &[String], effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>, verified_sidecars: &[(Option<String>, WasmPluginManifest)],
) -> Result<cordis_package_wasm::WasmCapabilityCeilingPolicy, String> {
  resolve_worker_wasm_capabilities_with_signed(wasm_inject, env_allow_list, effective_tree, wasm_manifests, verified_sidecars, &HashSet::new())
}
fn resolve_worker_wasm_capabilities_with_signed(
  wasm_inject: &[String], env_allow_list: &[String], effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>, verified_sidecars: &[(Option<String>, WasmPluginManifest)],
  signed_keys: &HashSet<String>,
) -> Result<cordis_package_wasm::WasmCapabilityCeilingPolicy, String> {
  let cli_inject: Vec<String> = wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned).collect();
  let env_allow: HashSet<&str> = env_allow_list.iter().map(String::as_str).map(str::trim).filter(|s| !s.is_empty()).collect();
  let verified_keys: HashSet<&str> = verified_sidecars.iter().flat_map(|(dk, sc)| [Some(sc.name.trim()), dk.as_deref().map(str::trim)]).flatten().filter(|k| !k.is_empty()).collect();
  let mut per_plugin: HashMap<String, PluginCeilingAcc> = HashMap::new();
  let mut merge_for_key = |k: &str, m: &WasmPluginManifest, add_cli_inject: bool| {
    if !k.is_empty() {
      let entry = per_plugin.entry(k.to_owned()).or_default();
      entry.merge_manifest(m);
      if add_cli_inject && m.signature.is_none() && !signed_keys.contains(k) {
        entry.inject.extend(cli_inject.iter().cloned());
      }
    }
  };
  let _ = walk_wasm_decls(effective_tree, |decl, _| -> Result<(), ()> {
    if let Ok(m) = parse_decl_wasm_manifest(decl) {
      let key = m.name.trim();
      if !verified_keys.contains(key) {
        merge_for_key(key, &m, true);
        let spec = decl_name(decl);
        if is_wasm_path(spec)
          && let Some(stem) = wasm_stem(spec).filter(|&s| s != key && !verified_keys.contains(s))
        {
          merge_for_key(stem, &m, true);
        }
      }
    }
    Ok(())
  });
  for (id_key, m) in wasm_manifests {
    let (mn, ik) = (m.name.trim(), id_key.trim());
    if !verified_keys.contains(mn) && !verified_keys.contains(ik) {
      merge_for_key(mn, m, true);
      if ik != mn {
        merge_for_key(ik, m, true);
      }
    }
  }
  for (decl_key, sidecar) in verified_sidecars {
    let sn = sidecar.name.trim();
    merge_for_key(sn, sidecar, false);
    if let Some(dk) = decl_key.as_deref().map(str::trim).filter(|k| !k.is_empty() && *k != sn) {
      merge_for_key(dk, sidecar, false);
    }
  }
  let ceilings = per_plugin.into_iter().map(|(plugin, acc)| Ok((plugin, acc.into_capability_set(&env_allow)?))).collect::<Result<HashMap<_, _>, String>>()?;
  Ok(cordis_package_wasm::WasmCapabilityCeilingPolicy::per_plugin(ceilings))
}
fn build_object_schema(fields: &[(&str, F, bool, Option<&str>)]) -> SchemaType {
  let mut b = SchemaType::object().lenient();
  for &(name, ty, req, desc) in fields {
    b = b.field(name, ty.ty(), req);
    if let Some(d) = desc {
      b = b.with_description(d);
    }
  }
  b.build()
}
fn builtin_schemas() -> &'static [SchemaType; 2] {
  static SCHEMAS: LazyLock<[SchemaType; 2]> = LazyLock::new(|| {
    let arr_of = |t: SchemaType| SchemaType::array(t).build();
    let plugin_spec = build_object_schema(&[
      ("id", F::Str, false, Some("Unique plugin instance identifier")),
      ("name", F::Str, true, Some("Built-in @cordisjs/* service name or .wasm plugin path")),
      ("fs_root", F::Str, false, Some("Confined filesystem root for WASM plugin")),
      ("disabled", F::Bool, false, Some("Disable this plugin entry")),
      ("config", F::AnyObj, false, Some("Plugin or service configuration object")),
      ("limits", F::AnyObj, false, Some("WASM resource limit overrides")),
      ("wasi", F::AnyObj, false, Some("WASI capability policy")),
      ("inject", F::Inject, false, Some("Host services injected into the plugin")),
      ("profile", F::Enum(&["minimal", "standard", "polyglot"]), false, None),
    ]);
    let plugin_build = build_object_schema(&[
      ("source", F::Str, true, Some("Plugin source directory")),
      ("sign_key", F::Str, false, Some("ML-DSA-65 signing secret key path")),
      ("output", F::Str, true, Some("Output .wasm artifact path")),
      ("artifact", F::Str, false, Some("Intermediate built .wasm artifact path")),
      ("id", F::Str, false, None),
      ("toolchain", F::Enum(&["auto", "rust"]), false, None),
      ("world", F::Enum(&["plugin", "wasi-http", "wasi-cloud"]), false, None),
      ("watch", F::StrOrArr, false, None),
      ("watch_ignore", F::StrOrArr, false, None),
      ("ignore_dirs", F::StrOrArr, false, None),
      ("watch_extensions", F::StrOrArr, false, None),
      ("build", F::StrOrArr, false, None),
    ]);
    let cordis_yml = SchemaType::object()
      .lenient()
      .field("plugins", arr_of(plugin_spec.clone()), false)
      .with_description("Plugin and service declarations")
      .field("wasm_plugins", arr_of(plugin_spec), false)
      .with_description("WASM plugin declarations")
      .field("builds", arr_of(plugin_build.clone()), false)
      .with_description("WASM plugin build targets")
      .field("plugin_builds", arr_of(plugin_build), false)
      .with_description("WASM plugin build targets")
      .build();
    let env = build_object_schema(&[
      ("mode", F::Str, false, Some("Environment mode name (e.g. development, production)")),
      ("env_dir", F::Str, false, Some("Directory containing .env files")),
      ("env_file_path", F::StrArr, false, Some("Explicit .env file paths")),
      ("env_prefix", F::StrArr, false, Some("Allowed environment variable prefixes")),
    ]);
    [cordis_yml, env]
  });
  &SCHEMAS
}
fn parse_field_schema(v: &ConfigValue) -> Result<WasmConfigFieldSchema, String> {
  #[derive(Deserialize)]
  #[serde(deny_unknown_fields)]
  struct FieldObj {
    r#type: String,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    secret: bool,
    #[serde(default)]
    default: Option<serde::de::IgnoredAny>,
  }
  let parse_ty = |s: &str| WasmConfigFieldType::parse(s).ok_or_else(|| format!("unknown config_schema field type `{}`", s.trim().to_ascii_lowercase()));
  match v {
    ConfigValue::String(s) => Ok(WasmConfigFieldSchema::optional(parse_ty(s)?)),
    ConfigValue::Object(o) => {
      let FieldObj { r#type, required, secret, default } = crate::config::deserialize_config_value(v, false, false).map_err(|e| format!("config_schema field: {e}"))?;
      let _ = default;
      let mut s = if required { WasmConfigFieldSchema::required(parse_ty(&r#type)?) } else { WasmConfigFieldSchema::optional(parse_ty(&r#type)?) };
      (s.secret, s.default) = (secret, o.get("default").cloned());
      Ok(s)
    }
    _ => Err("expected type string or field schema object".into()),
  }
}
fn parse_config_schema(v: &ConfigValue) -> Result<WasmConfigSchema, String> {
  let obj = v.as_object_ref().ok_or_else(|| "config_schema must be an object".to_owned())?;
  let mut schema = WasmConfigSchema::new();
  if let Some(fields) = obj.get("fields").and_then(ConfigValue::as_object_ref) {
    if let Some(strict) = obj.get("strict") {
      schema.strict = strict.as_bool().ok_or_else(|| "config_schema `strict` must be a boolean".to_owned())?;
    }
    for (k, fv) in fields {
      schema.fields.insert(k.clone(), parse_field_schema(fv)?);
    }
  } else {
    for (k, entry) in obj {
      if let ConfigValue::Bool(b) = entry
        && k == "strict"
      {
        schema.strict = *b;
      } else {
        schema.fields.insert(k.clone(), parse_field_schema(entry).map_err(|e| format!("config_schema field `{k}`: {e}"))?);
      }
    }
  }
  Ok(schema)
}
fn resolve_decl_wasm_manifest_with_sidecar(decl: &ConfigValue, sidecar: Option<(PathBuf, WasmPluginManifest)>, sig_signed: bool, detached_sig: Option<&Path>) -> Result<WasmPluginManifest, CoreError> {
  let spec = decl_name(decl);
  let logical = decl.spec_id().map(str::trim).filter(|s| !s.is_empty()).or_else(|| is_wasm_path(spec).then(|| wasm_stem(spec)).flatten()).unwrap_or(spec).to_owned();
  let (mut m, signed, sc_path) = sidecar.map_or_else(|| (WasmPluginManifest::new(logical.clone()), sig_signed, None), |(p, m)| (m.clone(), m.signature.is_some() || sig_signed, Some(p)));
  let overlay: DeclManifestOverlay =
    if matches!(decl, ConfigValue::Object(_)) { crate::config::deserialize_config_value(decl, false, false).map_err(|e| merr(spec, e.to_string()))? } else { DeclManifestOverlay::default() };
  let profile = overlay.profile.map(|s| WasmResourceProfile::parse(&s).ok_or_else(|| merr(spec, format!("unknown profile `{s}`")))).transpose()?;
  let limits: Option<WasmManifestLimits> =
    decl.get("limits").filter(|v| !matches!(v, ConfigValue::Null)).map(|v| crate::config::deserialize_config_value(v, true, true).map_err(|e| merr(spec, e.to_string()))).transpose()?;
  let wasi: Option<WasmWasiPolicy> =
    decl.get("wasi").filter(|v| !matches!(v, ConfigValue::Null)).map(|v| crate::config::deserialize_config_value(v, false, true).map_err(|e| merr(spec, e.to_string()))).transpose()?;
  let config_schema =
    decl.get("config_schema").or_else(|| decl.get("configSchema")).filter(|v| !matches!(v, ConfigValue::Null)).map(|v| parse_config_schema(v).map_err(|e| merr(spec, e))).transpose()?;
  let sig_suffix = detached_sig.map_or_else(String::new, |p| format!(" (detached signature {})", p.display()));
  let deny = |k: &str| match &sc_path {
    Some(p) => merr(spec, format!("inline `{k}` cannot alter signed sidecar {}{sig_suffix}", p.display())),
    None => merr(spec, format!("inline `{k}` cannot alter signed plugin{sig_suffix}")),
  };
  let apply_set = |k: &str, src: Option<HashSet<String>>, dst: &mut HashSet<String>| -> Result<(), CoreError> {
    if let Some(v) = src {
      ensure(!(signed && v != *dst), || deny(k))?;
      if !signed {
        *dst = v;
      }
    }
    Ok(())
  };
  for (k, src, dst) in [
    ("inject", overlay.inject.map(InjectSpec::into_set), &mut m.inject),
    ("events", overlay.events.map(StringOrVec::into_set), &mut m.allowed_events),
    ("allowed_outbound_hosts", overlay.allowed_outbound_hosts.map(StringOrVec::into_set), &mut m.allowed_outbound_hosts),
    ("allowed_env", overlay.allowed_env.map(StringOrVec::into_set), &mut m.allowed_env),
    ("allowed_kv_stores", overlay.allowed_kv_stores.map(StringOrVec::into_set), &mut m.allowed_kv_stores),
    ("allowed_variables", overlay.allowed_variables.map(StringOrVec::into_set), &mut m.allowed_variables),
    ("allowed_provides", overlay.allowed_provides.map(StringOrVec::into_set), &mut m.allowed_provides),
  ] {
    apply_set(k, src, dst)?;
  }
  if decl.get("intercept").and_then(ConfigValue::as_object).is_some_and(|o| o.iter().any(|(k, _)| k == "std:template" || k == "template")) {
    if signed {
      ensure(m.inject.contains("std:template"), || deny("intercept.template"))?;
    } else {
      m.inject.insert("std:template".to_owned());
    }
  }
  fn apply_opt<T: PartialEq>(k: &str, val: Option<T>, dst: &mut Option<T>, signed: bool, fill: bool, deny: &impl Fn(&str) -> CoreError) -> Result<(), CoreError> {
    if let Some(v) = val {
      ensure(!(signed && dst.as_ref() != Some(&v) && !(fill && dst.is_none())), || deny(k))?;
      *dst = Some(v);
    }
    Ok(())
  }
  apply_opt("fs_root", overlay.fs_root, &mut m.fs_root, signed, false, &deny)?;
  apply_opt("profile", profile, &mut m.profile, signed, false, &deny)?;
  apply_opt("limits", limits, &mut m.limits, signed, false, &deny)?;
  apply_opt("wasi", wasi, &mut m.wasi, signed, false, &deny)?;
  apply_opt("config_schema", config_schema, &mut m.config_schema, signed, false, &deny)?;
  apply_opt("signature", overlay.signature, &mut m.signature, signed, false, &deny)?;
  if let Some(v) = overlay.max_provided_services {
    ensure(!(signed && m.limits.as_ref().and_then(|l| l.max_provided_services) != Some(v)), || deny("max_provided_services"))?;
    m.limits.get_or_insert_with(Default::default).max_provided_services = Some(v);
  }
  if let Some(raw) = overlay.blake3 {
    parse_blake3_hex(&raw).map_err(|e| merr(spec, e))?;
    apply_opt("blake3", Some(raw.trim().to_ascii_lowercase()), &mut m.expected_blake3, signed, true, &deny)?;
  }
  if m.name.trim().is_empty() {
    m.name = logical;
  }
  m.validate().map_err(|e| merr(spec, e))?;
  Ok(m)
}
fn convert_config_value(val: &ConfigValue, depth: usize) -> Result<WireConfigValue, CoreError> {
  ensure(!(depth > cordis_package_wasm::wire::config::MAX_CONFIG_DECODE_DEPTH), || CoreError::custom("WASM config exceeds depth limit"))?;
  match val {
    ConfigValue::Null => Ok(WireConfigValue::Null),
    ConfigValue::Bool(b) => Ok(WireConfigValue::Bool(*b)),
    ConfigValue::Int(i) => Ok(WireConfigValue::Int(*i)),
    ConfigValue::Float(f) => Ok(WireConfigValue::Float(*f)),
    ConfigValue::String(s) => Ok(WireConfigValue::String(s.clone())),
    ConfigValue::Array(items) => Ok(WireConfigValue::Array(items.iter().map(|it| convert_config_value(it, depth + 1)).collect::<Result<_, _>>()?)),
    ConfigValue::Object(entries) => Ok(WireConfigValue::Object(entries.iter().map(|(k, v)| Ok::<_, CoreError>((k.clone(), convert_config_value(v, depth + 1)?))).collect::<Result<_, _>>()?)),
  }
}
#[cfg(feature = "hmr")]
pub(crate) fn resolve_wasm_manifest_from_preread(
  name: &str, decl: &ConfigValue, loader: &WasmPluginLoader, preloaded: Option<&WasmPluginManifest>, disk_sidecar: Option<(PathBuf, WasmPluginManifest)>, detached_sig: Option<&Path>,
  cli_inject: &[String],
) -> Result<WasmPluginManifest, (&'static str, String)> {
  finalize_wasm_manifest((name, decl), Some(loader), preloaded, disk_sidecar, cli_inject, detached_sig.map(Path::to_path_buf), false)
}
pub(crate) fn validate_manifest_policy(loader: &WasmPluginLoader, manifest: &WasmPluginManifest) -> Result<cordis_package_wasm::WasmResourceLimits, cordis_package_wasm::WasmHostError> {
  let limits = loader.resolve_manifest_limits(manifest)?;
  loader.resolve_manifest_wasi_policy(manifest)?;
  loader.resolve_manifest_fs_root(manifest)?;
  Ok(limits)
}
pub(crate) fn walk_wasm_decls<'a, E>(tree: &'a [ConfigValue], mut visit: impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject) -> Result<(), E>) -> Result<(), E> {
  tree.iter().try_for_each(|item| walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |decl, es, disabled| if !disabled { visit(decl, es) } else { Ok(()) }))
}
fn profile_rank(p: cordis_package_wasm::WasmResourceProfile) -> u8 {
  match p {
    cordis_package_wasm::WasmResourceProfile::Minimal => 0,
    cordis_package_wasm::WasmResourceProfile::Standard => 1,
    cordis_package_wasm::WasmResourceProfile::Polyglot => 2,
  }
}
fn resolve_confined_wasm_path(spec: &str, base_dir: Option<&Path>, canon_base: Option<&Path>) -> Result<PathBuf, String> {
  let clean = normalize_wasm_specifier(spec);
  let Some(base) = base_dir else {
    return if clean.starts_with("file://") {
      Url::parse(clean).map_err(|e| format!("INVALID_WASM_URL: `{spec}`: {e}"))?.to_file_path().map_err(|()| format!("INVALID_WASM_URL: `{spec}`"))
    } else {
      Ok(PathBuf::from(clean))
    };
  };
  let (_, rel) = validate_confined_wasm_specifier_with_canon(base, canon_base, spec)?;
  let res = match canon_base {
    Some(cb) => cordis_fs::canonicalize_under_canon_root(cb, &cb.join(&rel), false),
    None => canonicalize_confined(base, &base.join(&rel), false),
  };
  res.map_err(|e| match e {
    ConfineError::BaseIo(io) => format!("canonicalize {}: {io}", base.display()),
    ConfineError::TargetIo(io) => format!("canonicalize `{spec}`: {io}"),
    ConfineError::Escapes => format!("`{spec}` escapes {}", base.display()),
  })
}
fn resolve_wasm_manifest_with_sidecar_override(path: &Path, name: &str, decl: &ConfigValue, ctx: &WasmManifestResolveCtx<'_>) -> Result<WasmPluginManifest, (&'static str, String)> {
  let WasmManifestResolveCtx { base_dir, canon_base, loader, preloaded, verified_sidecar, cli_inject } = *ctx;
  let (disk, detached_sig) = if let Some(vs) = verified_sidecar {
    let det = if vs.signature.is_some() { None } else { Some(cordis_package_wasm::wasm_signature_sidecar_path(path)) };
    (Some((path.to_path_buf(), vs.clone())), det)
  } else {
    probe_confined_sidecars(path, base_dir, canon_base).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?
  };
  finalize_wasm_manifest((name, decl), loader, preloaded, disk, cli_inject, detached_sig, verified_sidecar.is_some())
}
pub(crate) fn prepare_wasm_decl_with_verified(
  decl: &ConfigValue, name: &str, base: (Option<&Path>, Option<&Path>), loader: Option<&WasmPluginLoader>, preloaded_manifests: &HashMap<String, WasmPluginManifest>,
  verified_manifests: &HashMap<PathBuf, WasmPluginManifest>, cli_inject: &[String],
) -> Result<(PathBuf, WasmPluginManifest), (&'static str, String)> {
  let (base_dir, canon_base) = base;
  parse_decl_wasi_http_routes(decl).map_err(|e| herr("WASI_HTTP_ROUTE_INVALID", e))?;
  if let Some(cfg) = decl.get("config") {
    config_value_to_wire(cfg).map_err(|e| herr("WASM_CONFIG_ENCODE_FAILED", e))?;
  }
  let path = resolve_confined_wasm_path(name, base_dir, canon_base).map_err(|e| herr("WASM_PATH_OUTSIDE_BASE_DIR", e))?;
  let preloaded = decl.spec_id().and_then(|id| preloaded_manifests.get(id));
  let verified = verified_manifests.get(&path);
  let manifest = resolve_wasm_manifest_with_sidecar_override(&path, name, decl, &WasmManifestResolveCtx { base_dir, canon_base, loader, preloaded, verified_sidecar: verified, cli_inject })?;
  Ok((path, manifest))
}
fn norm_fs_dir(raw: &str) -> Result<Url, CoreError> {
  let t = raw.trim();
  ensure(!(t.is_empty()), || fserr("empty path"))?;
  let mut url = resolve_path(PathInput::from(t), None).map_err(|e| fserr(format!("invalid path `{t}`: {e}")))?;
  url.set_query(None);
  url.set_fragment(None);
  if !url.path().ends_with('/') {
    let p = format!("{}/", url.path());
    url.set_path(&p);
  }
  Ok(url)
}
fn resolve_worker_wasm_profile(
  explicit: Option<cordis_package_wasm::WasmResourceProfile>, effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>,
  verified_sidecars: &[(Option<String>, WasmPluginManifest)],
) -> cordis_package_wasm::WasmResourceProfile {
  if let Some(p) = explicit {
    return p;
  }
  let mut highest = cordis_package_wasm::WasmResourceProfile::Minimal;
  let mut bump = |p| {
    if profile_rank(p) > profile_rank(highest) {
      highest = p;
    }
  };
  for m in wasm_manifests.values().chain(verified_sidecars.iter().map(|(_, m)| m)) {
    if let Some(p) = m.profile {
      bump(p);
    }
  }
  let _ = walk_wasm_decls(effective_tree, |_, es| -> Result<(), ()> {
    if let Some(p) = es.get("profile").and_then(ConfigValue::as_str).and_then(cordis_package_wasm::WasmResourceProfile::parse) {
      bump(p);
    }
    Ok(())
  });
  highest
}
struct WasmManifestResolveCtx<'a> {
  base_dir: Option<&'a Path>,
  canon_base: Option<&'a Path>,
  loader: Option<&'a WasmPluginLoader>,
  preloaded: Option<&'a WasmPluginManifest>,
  verified_sidecar: Option<&'a WasmPluginManifest>,
  cli_inject: &'a [String],
}
fn finalize_wasm_manifest(
  (name, decl): (&str, &ConfigValue), loader: Option<&WasmPluginLoader>, preloaded: Option<&WasmPluginManifest>, disk_sidecar: Option<(PathBuf, WasmPluginManifest)>, cli_inject: &[String],
  detached_sig: Option<PathBuf>, disk_verified: bool,
) -> Result<WasmPluginManifest, (&'static str, String)> {
  let sig_for = |m: &WasmPluginManifest, is_disk: bool| -> (bool, Option<PathBuf>) {
    if m.signature.is_some() {
      (true, None)
    } else if let Some(ref p) = detached_sig {
      (true, Some(p.clone()))
    } else {
      (is_disk && disk_verified, None)
    }
  };
  let (effective_sidecar, (is_signed, det_path)) = match (disk_sidecar, preloaded) {
    (Some((sp, sc)), Some(pm)) => {
      let (signed, det) = sig_for(&sc, true);
      if signed {
        let suffix = det.as_ref().map_or_else(String::new, |p| format!(" (detached signature {})", p.display()));
        ensure(*pm == sc, || herr("INVALID_WASM_MANIFEST", format!("manifest for `{name}` cannot alter signed sidecar {}{suffix}", sp.display())))?;
        (Some((sp, sc)), (signed, det))
      } else {
        (Some((PathBuf::from("<cli-manifest>"), pm.clone())), sig_for(pm, false))
      }
    }
    (Some((sp, sc)), None) => {
      let sig = sig_for(&sc, true);
      (Some((sp, sc)), sig)
    }
    (None, Some(pm)) => (Some((PathBuf::from("<cli-manifest>"), pm.clone())), sig_for(pm, false)),
    (None, None) => (None, (detached_sig.is_some(), detached_sig)),
  };
  let mut manifest = resolve_decl_wasm_manifest_with_sidecar(decl, effective_sidecar, is_signed, det_path.as_deref()).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
  if !is_signed && manifest.signature.is_none() && !cli_inject.is_empty() {
    manifest.inject.extend(cli_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned));
    manifest.validate().map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
  }
  if let Some(ref s) = manifest.config_schema {
    validate_decl_wasm_config(name, decl.get("config"), s).map_err(|e| herr("INVALID_WASM_CONFIG", e))?;
  }
  if let Some(l) = loader {
    validate_manifest_policy(l, &manifest).map_err(|e| herr("WASM_POLICY_DENIED", e))?;
  }
  Ok(manifest)
}
pub fn parse_decl_wasi_http_routes(decl: &ConfigValue) -> Result<Vec<DeclarativeWasiHttpRoute>, CoreError> {
  fn get_routes(v: &ConfigValue) -> Option<&ConfigValue> {
    v.get("routes").or_else(|| v.get("http_routes")).or_else(|| v.get("httpRoutes"))
  }
  let Some(raw) = get_routes(decl).or_else(|| decl.get("manifest").and_then(get_routes)) else {
    return Ok(Vec::new());
  };
  let items: &[ConfigValue] = match raw {
    ConfigValue::Null => return Ok(Vec::new()),
    ConfigValue::Array(xs) => xs.as_slice(),
    other => std::slice::from_ref(other),
  };
  let mut out = Vec::with_capacity(items.len());
  for item in items {
    let (method_raw, path_raw, max_body_bytes) = match item {
      ConfigValue::String(s) => {
        let t = s.trim();
        match t.split_once(char::is_whitespace) {
          Some((m, p)) => (m.trim(), p.trim(), 0usize),
          None => ("GET", t, 0usize),
        }
      }
      ConfigValue::Object(obj) => {
        let path = obj.get("path").and_then(ConfigValue::as_str).map(str::trim).unwrap_or_default();
        let method = obj.get("method").and_then(ConfigValue::as_str).map(str::trim).filter(|m| !m.is_empty()).unwrap_or("GET");
        let max_body = match obj.get("max_body_bytes").or_else(|| obj.get("maxBodyBytes")) {
          None | Some(ConfigValue::Null) => 0usize,
          Some(ConfigValue::Int(n)) if *n >= 0 => usize::try_from(*n).map_err(|_| cerr("WASI_HTTP_ROUTE_INVALID: max_body_bytes out of range"))?,
          _ => return Err(cerr("WASI_HTTP_ROUTE_INVALID: max_body_bytes must be a non-negative integer")),
        };
        (method, path, max_body)
      }
      other => return Err(cerr(format!("WASI_HTTP_ROUTE_INVALID: expected route string or object, got {}", other.kind()))),
    };
    let Some(method) = canonical_http_method(method_raw) else {
      return Err(cerr(format!("WASI_HTTP_ROUTE_INVALID: unsupported HTTP method `{method_raw}`")));
    };
    ensure(!path_raw.is_empty() && path_raw.starts_with('/') && !path_raw.contains('\0'), || cerr(format!("WASI_HTTP_ROUTE_INVALID: route path `{path_raw}` must start with `/`")))?;
    out.push(DeclarativeWasiHttpRoute { method: method.to_owned(), path: path_raw.to_owned(), max_body_bytes });
  }
  Ok(out)
}
pub(crate) fn wrap_component_with_wasi_http_routes(inner: CoreComponent, observer: WasmPluginObserver, routes: &[DeclarativeWasiHttpRoute]) -> Result<CoreComponent, CoreError> {
  if routes.is_empty() {
    return Ok(inner);
  }
  #[cfg(not(feature = "server"))]
  {
    let _ = (inner, observer);
    Err(cerr("WASI_HTTP_SERVER_DISABLED: declarative WASI HTTP routes require the `server` feature"))
  }
  #[cfg(feature = "server")]
  {
    use cordis_core::{EffectOutput, FiberOptions};
    use cordis_package_wasm::WasmComponentWorld;
    let bridge_inject = Inject::from_names([crate::runtime::WASM_HTTP_BRIDGE_SERVICE]);
    let inject = merge_component_inject(inner.inject_deps(), bridge_inject);
    let routes_arc: Arc<[DeclarativeWasiHttpRoute]> = Arc::from(routes.to_vec());
    Ok(
      CoreComponent::from_executor(Arc::new(move |ctx, raw_cfg| {
        let (inner, observer, routes_arc) = (inner.clone(), observer.clone(), Arc::clone(&routes_arc));
        Box::pin(async move {
          let child = ctx.use_component_with(inner, raw_cfg, FiberOptions::default())?;
          child.await_active().await?;
          let mount_res: Result<(), CoreError> = (|| {
            let handle = observer.latest_handle().ok_or_else(|| cerr("WASI_HTTP_HANDLE_MISSING: plugin did not produce an active handle"))?;
            ensure(handle.world() == WasmComponentWorld::WasiHttpProxy, || cerr("WASI_HTTP_WORLD_MISMATCH: declarative HTTP routes require a wasi:http/proxy component"))?;
            let bridge = ctx
              .get_named::<cordis_package_wasm::bridges::WasmHttpBridge>(crate::runtime::WASM_HTTP_BRIDGE_SERVICE)
              .ok_or_else(|| cerr("WASI_HTTP_BRIDGE_MISSING: @cordisjs/server is not active"))?;
            for r in routes_arc.iter() {
              bridge
                .mount_wasi_http_route(&ctx, &r.method, r.path.clone(), handle.clone(), r.max_body_bytes)
                .map_err(|e| cerr(format!("WASI_HTTP_ROUTE_MOUNT_FAILED: {} {}: {e}", r.method, r.path)))?;
            }
            Ok(())
          })();
          if let Err(e) = mount_res {
            let _ = child.dispose().await;
            return Err(e);
          }
          Ok(EffectOutput::async_disposer(move || {
            Box::pin(async move {
              let _ = child.dispose().await;
              Ok(())
            })
          }))
        })
      }))
      .with_name("wasm:wasi-http")
      .with_inject(inject),
    )
  }
}
pub(crate) fn walk_config_objects<'a, E>(v: &'a ConfigValue, extra_keys: &[&str], visit: &mut impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject, bool) -> Result<(), E>) -> Result<(), E> {
  fn inner<'a, E>(
    v: &'a ConfigValue, extra_keys: &[&str], anc_disabled: bool, depth: usize, visit: &mut impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject, bool) -> Result<(), E>,
  ) -> Result<(), E> {
    if depth >= MAX_EVAL_DEPTH {
      return Ok(());
    }
    match v {
      ConfigValue::Array(xs) => xs.iter().try_for_each(|i| inner(i, extra_keys, anc_disabled, depth + 1, visit)),
      ConfigValue::Object(es) => {
        let disabled = anc_disabled || matches!(es.get("disabled"), Some(ConfigValue::Bool(true)));
        if es.get("name").and_then(ConfigValue::as_str) == Some("@cordisjs/group")
          && let Some(sub) = es.get("config")
        {
          inner(sub, extra_keys, disabled, depth + 1, visit)?;
        }
        for &k in extra_keys {
          if let Some(sub) = es.get(k) {
            inner(sub, extra_keys, disabled, depth + 1, visit)?;
          }
        }
        visit(v, es, disabled)
      }
      _ => Ok(()),
    }
  }
  inner(v, extra_keys, false, 0, visit)
}
#[derive(Clone, Copy)]
pub(crate) enum ManifestCheckMode {
  Strict,
  Explicit,
  WithFallback,
}
pub(crate) fn verify_wasm_bundle_envelope(
  store: &cordis_package_wasm::TrustStore, wp: &Path, wasm_bytes: &[u8], envelope: &WasmSignedEnvelope, manifest: Option<&WasmPluginManifest>, expected_name: Option<&str>, mode: ManifestCheckMode,
) -> Result<cordis_package_wasm::VerifiedWasmArtifact, WasmHostError> {
  if let Some(hex) = manifest.and_then(|m| m.expected_blake3.as_ref()) {
    let expected = parse_blake3_hex(hex)?;
    let actual = cordis_integrity::blake3_hash(wasm_bytes);
    if actual != expected {
      return Err(WasmHostError::DigestMismatch { expected, actual });
    }
  }
  if envelope.body.manifest_digest.is_none() && manifest.is_some_and(WasmPluginManifest::has_policy_overrides) {
    return Err(WasmHostError::InvalidManifest(format!("signed wasm plugin {} has sidecar manifest policy overrides not bound by manifest_digest", wp.display())));
  }
  let fallback = (matches!(mode, ManifestCheckMode::WithFallback) && manifest.is_none() && envelope.body.manifest_digest.is_some()).then(|| WasmPluginManifest::new(expected_name.unwrap_or_default()));
  let check = (matches!(mode, ManifestCheckMode::Explicit) || envelope.body.manifest_digest.is_some()).then_some(manifest.or(fallback.as_ref())).flatten();
  verify_wasm_envelope(store, wasm_bytes, envelope, expected_name, check)
}
pub(crate) struct BootWasmPolicy {
  pub effective_profile: WasmResourceProfile,
  pub capabilities: cordis_package_wasm::WasmCapabilityCeilingPolicy,
  pub sidecar_manifests: Vec<(Option<String>, WasmPluginManifest)>,
  pub verified_boot: HashMap<PathBuf, VerifiedWasmBundle>,
}
pub(crate) struct BootWasmPolicyRequest<'a> {
  pub wasm_plugins: &'a [String],
  pub wasm_manifests: &'a HashMap<String, WasmPluginManifest>,
  pub wasm_inject: &'a [String],
  pub env_allow: &'a [String],
  pub explicit_profile: Option<WasmResourceProfile>,
  pub cfg_dir: &'a Path,
  pub effective_tree: &'a [ConfigValue],
  pub trust_store: Option<&'a cordis_package_wasm::TrustStore>,
  pub max_wasm_bytes: usize,
}
struct BootSidecarLoader<'a> {
  cfg_dir: &'a Path,
  canon_cfg: Option<PathBuf>,
  trust_store: &'a cordis_package_wasm::TrustStore,
  max_wasm_bytes: usize,
  verified_boot: HashMap<PathBuf, VerifiedWasmBundle>,
  unsigned_paths: HashSet<PathBuf>,
}
impl BootSidecarLoader<'_> {
  fn load(&mut self, raw: &str, explicit_id: Option<&str>, preloaded: Option<&WasmPluginManifest>) -> Result<Option<(PathBuf, bool)>, String> {
    let canon_cfg = match &self.canon_cfg {
      Some(c) => c.as_path(),
      None => self.canon_cfg.insert(std::fs::canonicalize(self.cfg_dir).map_err(|e| format!("failed to canonicalize wasm sidecar base directory {}: {e}", self.cfg_dir.display()))?).as_path(),
    };
    let wp = cordis_fs::resolve_relative_path(self.cfg_dir, normalize_wasm_specifier(raw));
    let (canon_dir, target) = confine_sidecar_with_canon(&wp, Some(self.cfg_dir), Some(canon_cfg), false)?;
    let expected_canon = canon_dir.as_deref().and_then(|cb| cordis_fs::normalize_confined_rel_path(target).map(|r| cb.join(r)));
    let has_preloaded_sig = preloaded.is_some_and(|m| m.signature.is_some());
    if let Some(ref key_path) = expected_canon {
      if let Some(existing) = self.verified_boot.get(key_path)
        && (existing.manifest.is_some() || preloaded.is_none())
      {
        let expected_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&wp, None, existing.manifest.as_ref(), explicit_id);
        if expected_name.as_deref().is_none_or(|n| existing.envelope.body.plugin_name.as_deref() == Some(n)) {
          return Ok(Some((key_path.clone(), existing.manifest.is_some())));
        }
        verify_wasm_bundle_envelope(self.trust_store, &wp, &existing.wasm_bytes, &existing.envelope, existing.manifest.as_ref(), expected_name.as_deref(), ManifestCheckMode::WithFallback)
          .map_err(|e| format!("wasm signature verification failed for {}: {e}", wp.display()))?;
        return Ok(Some((key_path.clone(), existing.manifest.is_some())));
      }
      if !has_preloaded_sig && self.unsigned_paths.contains(key_path) {
        return Ok(None);
      }
    }
    let Some(bundle) =
      read_confined_wasm_bundle_if_signed(target, canon_dir.as_deref(), self.max_wasm_bytes, crate::MAX_SIGNATURE_FILE_BYTES, MAX_MANIFEST_FILE_BYTES, has_preloaded_sig).map_err(|e| e.to_string())?
    else {
      if let Some(key_path) = expected_canon
        && !has_preloaded_sig
      {
        self.unsigned_paths.insert(key_path);
      }
      return Ok(None);
    };
    let baseline = decode_optional_sidecar(bundle.manifest_path.as_deref(), bundle.manifest_bytes.as_deref())?.map(|(_, m)| m).or_else(|| preloaded.cloned());
    let envelope = match &bundle.sig_bytes {
      Some(sb) => decode_wasm_envelope(sb).map_err(|e| format!("failed to decode wasm signature {}: {e}", bundle.sig_path.as_deref().unwrap_or(&wp).display()))?,
      None => match baseline.as_ref().and_then(|m| m.signature.clone()) {
        Some(env) => env,
        None => return Ok(None),
      },
    };
    let expected_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&wp, None, baseline.as_ref(), explicit_id);
    let v = verify_wasm_bundle_envelope(self.trust_store, &wp, &bundle.wasm_bytes, &envelope, baseline.as_ref(), expected_name.as_deref(), ManifestCheckMode::WithFallback)
      .map_err(|e| format!("wasm signature verification failed for {}: {e}", wp.display()))?;
    let manifest_digest = baseline.as_ref().map(cordis_package_wasm::manifest_canonical_digest);
    let wasm_path = if canon_dir.is_some() { bundle.wasm_path } else { std::fs::canonicalize(&bundle.wasm_path).unwrap_or(bundle.wasm_path) };
    let has_manifest = baseline.is_some();
    self.verified_boot.insert(
      wasm_path.clone(),
      VerifiedWasmBundle {
        wasm_path: wasm_path.clone(),
        wasm_bytes: bundle.wasm_bytes,
        digest: v.digest,
        signer_key_id: v.signer_key_id.unwrap_or(envelope.key_id),
        envelope,
        manifest_path: bundle.manifest_path,
        manifest: baseline,
        manifest_digest,
      },
    );
    Ok(Some((wasm_path, has_manifest)))
  }
}
pub(crate) fn prepare_boot_wasm_policy(req: BootWasmPolicyRequest<'_>) -> Result<BootWasmPolicy, String> {
  let (mut sidecar_manifests, mut signed_no_sidecar_keys, mut verified_boot) = (Vec::new(), HashSet::new(), HashMap::new());
  if let Some(store) = req.trust_store {
    let mut loader = BootSidecarLoader { cfg_dir: req.cfg_dir, canon_cfg: None, trust_store: store, max_wasm_bytes: req.max_wasm_bytes, verified_boot: HashMap::new(), unsigned_paths: HashSet::new() };
    let mut record = |raw: &str, explicit_id: Option<&str>, preloaded: Option<&WasmPluginManifest>, decl_key: Option<String>| -> Result<(), String> {
      if let Some((path, _)) = loader.load(raw, explicit_id, preloaded)?
        && let Some(bundle) = loader.verified_boot.get(&path)
      {
        if let Some(m) = &bundle.manifest {
          sidecar_manifests.push((decl_key, m.clone()));
        } else {
          for k in [decl_key.as_deref(), bundle.envelope.body.plugin_name.as_deref()].into_iter().flatten().map(str::trim).filter(|s| !s.is_empty()) {
            signed_no_sidecar_keys.insert(k.to_owned());
          }
        }
      }
      Ok(())
    };
    for (idx, raw) in req.wasm_plugins.iter().enumerate() {
      let (stem, cli_id) = (wasm_stem(raw).map(str::to_owned), format!("cli-wasm-{idx}"));
      let preloaded = stem.as_deref().and_then(|s| req.wasm_manifests.get(s)).or_else(|| req.wasm_manifests.get(&cli_id));
      let explicit_id = preloaded.map(|m| m.name.as_str()).filter(|s| !s.trim().is_empty());
      record(raw, explicit_id, preloaded, stem.or(Some(cli_id)))?;
    }
    walk_wasm_decls(req.effective_tree, |decl, es| -> Result<(), String> {
      if let Some(name) = es.get("name").and_then(ConfigValue::as_str).filter(|n| cordis_package_wasm::is_wasm_path(n)) {
        let (spec_id, stem) = (decl.spec_id().map(str::trim).filter(|s| !s.is_empty()), wasm_stem(name).map(str::to_owned));
        let preloaded = spec_id.and_then(|id| req.wasm_manifests.get(id)).or_else(|| stem.as_deref().and_then(|s| req.wasm_manifests.get(s)));
        record(name, spec_id, preloaded, spec_id.map(str::to_owned).or(stem))?;
      }
      Ok(())
    })?;
    verified_boot = loader.verified_boot;
  }
  let effective_profile = resolve_worker_wasm_profile(req.explicit_profile, req.effective_tree, req.wasm_manifests, &sidecar_manifests);
  let capabilities = resolve_worker_wasm_capabilities_with_signed(req.wasm_inject, req.env_allow, req.effective_tree, req.wasm_manifests, &sidecar_manifests, &signed_no_sidecar_keys)?;
  Ok(BootWasmPolicy { effective_profile, capabilities, sidecar_manifests, verified_boot })
}
pub(crate) fn build_cli_wasm_inserts(
  wasm_plugins: &[String], wasm_manifests: &[String], wasm_inject: &[String], wasm_preopened_dirs: &[cordis_package_wasm::WasmWasiPreopenDir], base_dir: &Path, cfg_dir: &Path,
) -> Result<(Vec<ConfigValue>, HashMap<String, WasmPluginManifest>), String> {
  let (mut manifests, mut manifests_by_name) = (Vec::with_capacity(wasm_manifests.len()), HashMap::with_capacity(wasm_manifests.len()));
  for raw in wasm_manifests {
    let manifest = load_wasm_manifest_file(&cordis_fs::resolve_relative_path(base_dir, raw))?;
    ensure(manifest.name.is_empty() || manifests_by_name.insert(manifest.name.clone(), manifests.len()).is_none(), || format!("duplicate --wasm-manifest name {:?}", manifest.name))?;
    manifests.push(manifest);
  }
  let trimmed_inject: Vec<&str> = wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
  if wasm_plugins.is_empty() {
    let mut typed = HashMap::with_capacity(manifests.len());
    for (idx, m) in manifests.into_iter().enumerate() {
      let name = m.name.trim();
      ensure(!name.is_empty(), || format!("unnamed --wasm-manifest {:?} cannot match any cordis.yml plugin without a non-empty `name`", wasm_manifests.get(idx).map_or("<unnamed>", String::as_str)))?;
      typed.insert(name.to_owned(), m);
    }
    return Ok((Vec::new(), typed));
  }
  let (mut used, mut matched_indices) = (vec![false; manifests.len()], vec![None; wasm_plugins.len()]);
  for (idx, raw) in wasm_plugins.iter().enumerate() {
    if let Some(&m_idx) = Path::new(normalize_wasm_specifier(raw)).file_stem().and_then(|s| s.to_str()).and_then(|st| manifests_by_name.get(st))
      && !used[m_idx]
    {
      (used[m_idx], matched_indices[idx]) = (true, Some(m_idx));
    }
  }
  if manifests.len() == wasm_plugins.len() {
    let mut rem = used.iter().enumerate().filter_map(|(i, &u)| (!u).then_some(i)).collect::<Vec<_>>().into_iter();
    for slot in matched_indices.iter_mut().filter(|s| s.is_none()) {
      if let Some(m_idx) = rem.next() {
        (used[m_idx], *slot) = (true, Some(m_idx));
      }
    }
  }
  if let Some(u) = used.iter().position(|&u| !u) {
    let label = if manifests[u].name.is_empty() { wasm_manifests.get(u).map_or("<unnamed>", String::as_str) } else { manifests[u].name.as_str() };
    return Err(format!("unmatched --wasm-manifest {label:?} does not match any --wasm plugin"));
  }
  let (canon_cfg_dir, mut inserts, mut typed) = (std::fs::canonicalize(cfg_dir).ok(), Vec::with_capacity(wasm_plugins.len()), HashMap::new());
  for (idx, raw) in wasm_plugins.iter().enumerate() {
    let clean_raw = normalize_wasm_specifier(raw);
    let p = Path::new(clean_raw);
    let specifier = (p.is_absolute())
      .then(|| {
        canon_cfg_dir.as_deref().and_then(|cb| cordis_fs::canonicalize_under_canon_root(cb, p, true).ok().and_then(|cp| cp.strip_prefix(cb).ok().map(|r| r.to_string_lossy().replace('\\', "/"))))
      })
      .flatten()
      .unwrap_or_else(|| raw.clone());
    let matched = matched_indices[idx].map(|m_idx| &manifests[m_idx]);
    let plugin_id = matched.filter(|m| !m.name.is_empty()).map_or_else(|| format!("cli-wasm-{idx}"), |m| m.name.clone());
    let mut fields = vec![("id".into(), ConfigValue::String(plugin_id.clone())), ("name".into(), ConfigValue::String(specifier.clone()))];
    let push_inject = |fields: &mut Vec<(String, ConfigValue)>, mut base: Vec<String>| {
      let mut seen: HashSet<String> = base.iter().cloned().collect();
      base.extend(trimmed_inject.iter().filter(|&&svc| seen.insert(svc.to_owned())).map(|&svc| svc.to_owned()));
      if !base.is_empty() {
        fields.push(("inject".into(), ConfigValue::Array(base.into_iter().map(ConfigValue::String).collect())));
      }
    };
    if let Some(m) = matched {
      if !trimmed_inject.is_empty() {
        let is_signed = if m.signature.is_some() {
          true
        } else if let Some(cc) = canon_cfg_dir.as_deref() {
          let (_, rel) = validate_confined_wasm_specifier_with_canon(cfg_dir, Some(cc), &specifier)?;
          probe_confined_sidecars(&rel, Some(cfg_dir), Some(cc))?.1.is_some()
        } else {
          false
        };
        if is_signed {
          let mut base: Vec<String> = m.inject.iter().cloned().collect();
          base.sort();
          push_inject(&mut fields, base);
        }
      }
      typed.insert(plugin_id, m.clone());
    } else {
      push_inject(&mut fields, Vec::new());
      if !wasm_preopened_dirs.is_empty() {
        let (_, rel) = validate_confined_wasm_specifier_with_canon(cfg_dir, canon_cfg_dir.as_deref(), &specifier)?;
        let (sidecar, sig) = probe_confined_sidecars(&rel, Some(cfg_dir), canon_cfg_dir.as_deref())?;
        if sidecar.is_none() && sig.is_none() {
          let s = |v: &str| ConfigValue::String(v.into());
          let dirs = wasm_preopened_dirs
            .iter()
            .map(|d| {
              let mode = match d.mode {
                cordis_package_wasm::WasmWasiPreopenMode::ReadOnly => "read_only",
                cordis_package_wasm::WasmWasiPreopenMode::ReadWrite => "read_write",
              };
              ConfigValue::object(vec![("host_path".into(), s(&d.host_path)), ("guest_path".into(), s(&d.guest_path)), ("mode".into(), s(mode))])
            })
            .collect();
          fields.push((
            "wasi".into(),
            ConfigValue::object(vec![
              ("stdio_mode".into(), s("bounded_logger")),
              ("allow_stdout".into(), ConfigValue::Bool(true)),
              ("allow_stderr".into(), ConfigValue::Bool(true)),
              ("preopened_dirs".into(), ConfigValue::Array(dirs)),
            ]),
          ));
        }
      }
    }
    inserts.push(ConfigValue::object(fields));
  }
  Ok((inserts, typed))
}
pub(crate) async fn spawn_wasm_inner_fiber(
  inner_ctx: &cordis_core::Context, decl: &ConfigValue, name: &str, group_path: &[String], decl_inject: Inject, wasm: &WasmSpawnerState,
) -> Result<cordis_core::Fiber, CoreError> {
  use cordis_core::{EffectOutput, FiberOptions};
  use cordis_package_wasm::{CompileOptions, ComponentOptions, WasmPluginAbiVersion, WasmPluginConfig, WasmSource};
  let loader = wasm.ensure_loader_async().await?;
  let expected_rev = wasm.active_revision.load(Ordering::Acquire);
  let key = (group_path.to_vec(), decl.spec_id().map(str::to_owned), name.to_owned());
  let cached = {
    let mut map = lock(&wasm.prevalidated);
    match map.remove(&key) {
      Some((rev, path, manifest)) if rev == expected_rev => Some((path, manifest)),
      _ => None,
    }
  };
  let (path, manifest) = match cached {
    Some(pre) => pre,
    None => {
      let (decl_b, name_b, base_dir_b, loader_b, preloaded_b, cli_inject_b) =
        (decl.clone(), name.to_owned(), wasm.base_dir.clone(), loader.clone(), Arc::clone(&wasm.preloaded_manifests), Arc::clone(&wasm.cli_inject));
      let verified_manifests: HashMap<PathBuf, WasmPluginManifest> = lock(&wasm.verified_boot).iter().filter_map(|(p, b)| b.manifest.as_ref().map(|m| (p.clone(), m.clone()))).collect();
      crate::blocking(
        move || {
          prepare_wasm_decl_with_verified(&decl_b, &name_b, (base_dir_b.as_deref(), None), Some(&loader_b), &preloaded_b, &verified_manifests, &cli_inject_b)
            .map_err(|(c, m)| cerr(format!("{c}: {m}")))
        },
        |e| cerr(format!("WASM_PREPARE_JOIN_ERROR: {e}")),
      )
      .await?
    }
  };
  let pre_verified = Mutex::new(
    (!manifest.name.trim().is_empty())
      .then(|| lock(&wasm.verified_boot).get_mut(&path).and_then(|b| (!b.wasm_bytes.is_empty()).then(|| (std::mem::take(&mut b.wasm_bytes), b.envelope.clone()))))
      .flatten(),
  );
  let manifest = Arc::new(manifest);
  let preloaded_manifest = decl.spec_id().and_then(|id| wasm.preloaded_manifests.get(id)).cloned();
  let wrapper_inject = decl_inject.clone();
  let shared = Arc::new((path, manifest, loader, wasm.plugins.clone(), preloaded_manifest, decl_inject, wasm.base_dir.clone(), pre_verified, Arc::clone(&wasm.cli_inject)));
  let wrapper = CoreComponent::from_executor(Arc::new(move |ctx, raw_cfg| {
    let shared = Arc::clone(&shared);
    Box::pin(async move {
      let (path, manifest, loader, table, preloaded_manifest, decl_inject, base_dir, pre_verified, cli_inject) = &*shared;
      let cur = raw_cfg.downcast::<ConfigValue>().map_err(|_| cerr("wasm config mismatch"))?;
      if matches!(cur.get("disabled"), Some(ConfigValue::Bool(true))) {
        return Ok(EffectOutput::None);
      }
      let cur_routes = parse_decl_wasi_http_routes(&cur)?;
      let (source, envelope, compile_manifest) = match lock(pre_verified).take() {
        Some((bytes, env)) => {
          if let Some(expected_md) = env.body.manifest_digest {
            let actual_md = cordis_package_wasm::manifest_canonical_digest(manifest);
            ensure(expected_md == actual_md, || {
              cerr(format!(
                "INVALID_WASM_MANIFEST: resolved manifest for `{}` diverges from signed sidecar bound by detached signature {} (manifest_digest mismatch)",
                manifest.name,
                cordis_package_wasm::wasm_signature_sidecar_path(path).display()
              ))
            })?;
          }
          let pass_env = manifest.signature.is_none().then_some(env);
          (WasmSource::bytes(manifest.name.clone(), bytes), pass_env, (**manifest).clone())
        }
        None => (WasmSource::File(path.clone()), None, (**manifest).clone()),
      };
      let compiled = loader
        .compile(source, CompileOptions { envelope, manifest: Some(compile_manifest), ..Default::default() })
        .await
        .map_err(|e| cerr(format!("WASM_COMPILE_FAILED: {e}")))?
        .ok_or_else(|| cerr("WASM_COMPILE_FAILED: unexpected cache skip"))?;
      let (digest, signer_key_id) = (compiled.digest(), compiled.signer_key_id());
      let wasm_cfg = match (compiled.abi_version(), cur.get("config")) {
        (WasmPluginAbiVersion::V1_0_0, Some(v)) => WasmPluginConfig::from_value(&config_value_to_wire(v)?).map_err(|e| cerr(format!("WASM_CONFIG_ENCODE_FAILED: {e}")))?,
        _ => WasmPluginConfig::empty(),
      };
      let observer = WasmPluginObserver::new();
      let raw_component = loader
        .into_component(compiled, ComponentOptions { manifest: Some((**manifest).clone()), observer: Some(observer.clone()), ..Default::default() })
        .map_err(|e| cerr(format!("WASM_POLICY_DENIED: {e}")))?;
      let child_inject = merge_component_inject(raw_component.inject_deps(), decl_inject.clone());
      let raw_component = raw_component.with_inject(child_inject);
      let component = wrap_component_with_wasi_http_routes(raw_component, observer.clone(), &cur_routes)?;
      let child = ctx.use_component_with(component.clone(), Arc::new(wasm_cfg), FiberOptions::default())?;
      match child.settle().await {
        cordis_core::FiberSnapshot::Active | cordis_core::FiberSnapshot::Pending { .. } => {}
        cordis_core::FiberSnapshot::Failed { reason } => return Err(cerr(reason)),
        cordis_core::FiberSnapshot::Disposed => return Err(CoreError::Disposed),
        _ => return Err(CoreError::NotRunning),
      }
      let fid = ctx.fiber().id();
      let (pm, di, bd, ci) = (preloaded_manifest.clone(), decl_inject.clone(), base_dir.clone(), Arc::clone(cli_inject));
      let reload_context = Some(WasmDeclReloadContext { decl: (*cur).clone(), preloaded_manifest: pm, decl_inject: di, base_dir: bd, http_routes: cur_routes, cli_inject: ci });
      table.record_for_fiber(fid, ActiveWasmPlugin { path: path.clone(), component, manifest: Arc::clone(manifest), observer, digest, signer_key_id, reload_context });
      let tbl = table.clone();
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          _ = (child.dispose().await, tbl.remove_by_fiber(fid));
          Ok(())
        })
      }))
    })
  }))
  .with_name(format!("wasm:{name}"))
  .with_inject(wrapper_inject);
  inner_ctx.use_component_with(wrapper, Arc::new(decl.clone()), FiberOptions::default())
}

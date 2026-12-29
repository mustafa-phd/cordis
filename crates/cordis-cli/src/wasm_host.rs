#[cfg(feature = "template")]
use crate::env::validate_rel_path;
use crate::{MAX_EVAL_DEPTH, MAX_EVAL_NODES, MAX_MANIFEST_FILE_BYTES, MAX_MANIFEST_YAML_EXPANDED_BYTES, ensure, include::merge_component_inject};
use cordis_core::{Component as CoreComponent, CoreError, Inject, lock::lock};
use cordis_fs::{ConfineError, FsIntercept, FsPermissionSet, PathInput, canonicalize_confined, has_traversal_or_abs, parent_dir_or_dot, resolve_path};
use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
use cordis_logger::{LoggerIntercept, LoggerLevel};
use cordis_package_wasm::wasm_policy::strip_query_and_fragment;
use cordis_package_wasm::{
  VerifiedWasmBundle, WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmHostError, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceProfile, WasmSignedEnvelope,
  WireConfigValue, decode_and_validate_sidecar, decode_wasm_envelope, is_wasm_path, load_wasm_sidecar_manifest_confined, parse_blake3_hex, read_confined_wasm_bundle,
  read_confined_wasm_bundle_if_signed, read_confined_wasm_sidecars, verify_wasm_envelope,
};
use cordis_spec::{SchemaType, value::ConfigValue};
#[cfg(feature = "template")]
use cordis_template::TemplateInterceptMeta;
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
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
  pub ignore_decl_id: bool,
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
#[derive(Debug, Clone, Default)]
pub(crate) struct WasmManifestRegistry {
  by_decl_id: HashMap<String, WasmPluginManifest>,
  by_stem: HashMap<String, WasmPluginManifest>,
  synthetic_cli_ids: HashSet<String>,
}
impl WasmManifestRegistry {
  pub(crate) fn from_map(map: HashMap<String, WasmPluginManifest>) -> Self {
    Self { by_decl_id: HashMap::new(), by_stem: map, synthetic_cli_ids: HashSet::new() }
  }
  fn is_synthetic_cli_id(&self, id: &str) -> bool {
    self.synthetic_cli_ids.contains(id)
  }
  pub(crate) fn resolve(&self, decl_id: Option<&str>, name: &str) -> Option<&WasmPluginManifest> {
    let id = decl_id.map(str::trim).filter(|s| !s.is_empty());
    id.and_then(|k| self.by_decl_id.get(k))
      .or_else(|| id.filter(|k| !self.synthetic_cli_ids.contains(*k)).and_then(|k| self.by_stem.get(k)))
      .or_else(|| wasm_stem(name).and_then(|st| self.by_stem.get(st)))
  }
  pub(crate) fn all_manifests(&self) -> impl Iterator<Item = (&str, &WasmPluginManifest)> {
    self.by_decl_id.iter().chain(self.by_stem.iter()).map(|(k, v)| (k.as_str(), v))
  }
  fn to_flat_map(&self) -> HashMap<String, WasmPluginManifest> {
    self.all_manifests().map(|(k, v)| (k.to_owned(), v.clone())).collect()
  }
}
#[derive(Clone)]
pub struct WasmSpawnerState {
  pub loader: Arc<tokio::sync::OnceCell<WasmPluginLoader>>,
  profile: WasmResourceProfile,
  pub plugins: WasmPluginTable,
  pub base_dir: Option<PathBuf>,
  pub(crate) manifest_registry: Arc<WasmManifestRegistry>,
  pub cli_inject: Arc<[String]>,
  pub active_revision: Arc<AtomicU64>,
  pub prevalidated: PrevalidatedWasmMap,
  pub verified_boot: VerifiedBootWasmMap,
}
#[derive(Clone, Copy)]
enum F {
  Str,
  #[cfg(feature = "template")]
  Str1,
  Bool,
  AnyObj,
  StrArr,
  StrOrArr,
  Inject,
  Enum(&'static [&'static str]),
}
pub(crate) fn normalize_wasm_specifier(spec: &str) -> &str {
  strip_query_and_fragment(spec).trim()
}
fn wasm_stem(spec: &str) -> Option<&str> {
  Path::new(normalize_wasm_specifier(spec)).file_stem().and_then(|s| s.to_str()).map(str::trim).filter(|s| !s.is_empty())
}
pub fn parse_decl_wasm_manifest(decl: &ConfigValue) -> Result<WasmPluginManifest, CoreError> {
  resolve_decl_wasm_manifest_with_sidecar(decl, None, false, None, false)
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
  match (canon_base, base_dir) {
    (Some(c), _) => Ok((Some(c.to_path_buf()), strip_under_base(wasm_path, c, base_dir))),
    (None, Some(b)) => {
      let c = std::fs::canonicalize(b).map_err(|e| format!("failed to canonicalize wasm sidecar base directory {}: {e}", b.display()))?;
      Ok((Some(c.clone()), strip_under_base(wasm_path, &c, Some(b))))
    }
    (None, None) if fallback_parent => {
      let parent = parent_dir_or_dot(wasm_path);
      let c = std::fs::canonicalize(parent).map_err(|e| format!("failed to canonicalize wasm sidecar directory {}: {e}", parent.display()))?;
      Ok((Some(c), Path::new(wasm_path.file_name().ok_or_else(|| format!("wasm path {} has no file name", wasm_path.display()))?)))
    }
    (None, None) => Ok((None, wasm_path)),
  }
}
pub(crate) fn confine_sidecar_target<'a>(wasm_path: &'a Path, base_dir: Option<&Path>, fallback_parent: bool) -> Result<(Option<PathBuf>, &'a Path), String> {
  confine_sidecar_with_canon(wasm_path, base_dir, None, fallback_parent)
}
pub(crate) fn decode_optional_sidecar(manifest_path: Option<&Path>, manifest_bytes: Option<&[u8]>) -> Result<Option<(PathBuf, WasmPluginManifest)>, String> {
  manifest_path.zip(manifest_bytes).map(|(p, b)| Ok((p.to_path_buf(), decode_and_validate_sidecar(b, p).map_err(|e| e.to_string())?))).transpose()
}
pub(crate) fn decode_bundle_envelope(sig_bytes: Option<&[u8]>, manifest: Option<&WasmPluginManifest>) -> Result<Option<WasmSignedEnvelope>, WasmHostError> {
  Ok(sig_bytes.map(decode_wasm_envelope).transpose()?.or_else(|| manifest.and_then(|m| m.signature.clone())))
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
  let esc = || format!("wasm `{spec}` escapes {}", base.display());
  ensure(!(clean.is_empty() || clean.contains('\0') || (clean.len() >= 5 && clean[..5].eq_ignore_ascii_case("file:"))), || format!("wasm `{spec}` must be relative to {}", base.display()))?;
  let rel_candidate = if p.is_absolute() {
    p.strip_prefix(base)
      .ok()
      .or_else(|| canon_base.and_then(|cb| p.strip_prefix(cb).ok()))
      .map(Path::to_path_buf)
      .or_else(|| canon_base.is_none().then(|| std::fs::canonicalize(base).ok().and_then(|cb| p.strip_prefix(&cb).ok().map(Path::to_path_buf))).flatten())
      .ok_or_else(esc)?
  } else {
    ensure(!has_traversal_or_abs(p), esc)?;
    p.to_path_buf()
  };
  let rel = cordis_fs::normalize_confined_rel_path(&rel_candidate).filter(|r| !r.as_os_str().is_empty()).ok_or_else(esc)?;
  ensure(rel.components().any(|c| matches!(c, Component::Normal(_))), || format!("wasm `{spec}` has no file component"))?;
  Ok((clean, rel))
}
pub(crate) fn check_confined_wasm_file(base: &Path, spec: &str) -> Result<(), (&'static str, String)> {
  let canon_base = std::fs::canonicalize(base).map_err(|e| ("wasm_confinement", format!("canonicalize {}: {e}", base.display())))?;
  let (_, rel) = validate_confined_wasm_specifier_with_canon(base, Some(&canon_base), spec).map_err(|m| ("wasm_confinement", m))?;
  let anchor = cordis_fs::open_dir_nofollow(&canon_base).map_err(|e| ("wasm_confinement", format!("failed to open wasm base directory {}: {e}", canon_base.display())))?;
  let display = canon_base.join(&rel);
  let missing = || Err(("missing_file", format!("extra WASM plugin not found: {}", display.display())));
  match cordis_fs::open_file_nofollow_in_dir(&anchor, &rel, cordis_fs::SafeOpenOptions::read_only()) {
    Ok(file) if file.metadata().is_ok_and(|m| m.is_file()) => Ok(()),
    Ok(_) => missing(),
    Err(e) if cordis_fs::is_symlink_io_error(&e, &anchor, &rel) => {
      Err(("wasm_confinement", format!("symlink rejected for wasm module {} within base directory {}: {e}", display.display(), canon_base.display())))
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => missing(),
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
      #[cfg(feature = "template")]
      Self::Str1 => SchemaType::from(cordis_spec::SchemaKind::String { min_len: Some(1), max_len: None, one_of: None, format: None }),
      Self::Bool => SchemaType::boolean(),
      Self::AnyObj => SchemaType::object().lenient().build(),
      Self::StrArr => sa(),
      Self::StrOrArr => SchemaType::union([s(), sa()]),
      Self::Inject => SchemaType::union([s(), sa(), SchemaType::object().lenient().build()]),
      Self::Enum(vs) => SchemaType::one_of(vs.iter().copied()),
    }
  }
}
pub use cordis_package_wasm::decl_wasm_manifest_schema;
#[cfg(feature = "template")]
fn template_service_config_schema() -> &'static SchemaType {
  static SCHEMA: LazyLock<SchemaType> = LazyLock::new(|| {
    let base = [("template", F::Str1, true, Some("Relative template path to render")), ("stream", F::Bool, false, Some("Enable streaming HTML responses"))];
    let det = build_object_schema(false, &base);
    let item = build_object_schema(false, &[("path", F::Str1, true, Some("HTTP route path starting with `/`")), base[0], base[1]]);
    let routes = SchemaType::union([SchemaType::map(SchemaType::union([F::Str1.ty(), det])), SchemaType::array(item).build()]);
    let cli = SchemaType::object()
      .field("dir", F::Str1.ty(), false)
      .with_description("Relative directory under project root to preload and watch templates")
      .field("root", F::Str1.ty(), false)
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
fn obj_get_any<'a>(obj: &'a cordis_spec::ConfigObject, keys: &[&str]) -> Option<&'a ConfigValue> {
  keys.iter().find_map(|k| obj.get(k)).filter(|v| !matches!(v, ConfigValue::Null))
}
fn reject_unknown_keys(obj: &cordis_spec::ConfigObject, allowed: &[&str]) -> Result<(), String> {
  obj.iter().find(|(k, _)| !allowed.contains(&k.as_str())).map_or(Ok(()), |(k, _)| Err(format!("unknown field `{k}`")))
}
fn parse_str_or_vec_set(v: &ConfigValue) -> Result<HashSet<String>, String> {
  match v {
    ConfigValue::String(s) => Ok(Some(s.trim()).filter(|s| !s.is_empty()).map(str::to_owned).into_iter().collect()),
    ConfigValue::Array(xs) => xs
      .iter()
      .filter_map(|it| match it.as_str().map(str::trim) {
        Some("") => None,
        Some(s) => Some(Ok(s.to_owned())),
        None => Some(Err(format!("expected string, got {}", it.kind()))),
      })
      .collect(),
    _ => Err(format!("expected string or array of strings, got {}", v.kind())),
  }
}
fn parse_inject_set(v: &ConfigValue) -> Result<HashSet<String>, String> {
  let norm = |s: &str| if s == "template" { "std:template".to_owned() } else { s.to_owned() };
  match v {
    ConfigValue::Object(m) => Ok(m.iter().filter(|(k, val)| !matches!(val, ConfigValue::Bool(false) | ConfigValue::Null) && !k.trim().is_empty()).map(|(k, _)| norm(k.trim())).collect()),
    _ => Ok(parse_str_or_vec_set(v)?.into_iter().map(|s| norm(&s)).collect()),
  }
}
impl TableInner {
  fn evict(&mut self, path: &Path) -> Option<ActiveWasmPlugin> {
    let false = self.by_path.get_mut(path).is_some_and(|(_, r)| (*r > 1).then(|| *r -= 1).is_some()) else { return None };
    let (p, _) = self.by_path.remove(path)?;
    _ = self.ledger.append_postcard("include.wasm.unload", &(p.path.to_string_lossy().into_owned(), p.digest));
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
    let (mut st, path) = (lock(&self.inner), plugin.path.clone());
    _ = st.ledger.append_postcard("include.wasm.load", &(path.to_string_lossy().into_owned(), plugin.digest, plugin.signer_key_id));
    if let Some(prev) = st.by_fiber.insert(fiber_id, path.clone()) {
      let false = (prev == path && st.by_path.get_mut(&path).map(|(slot, _)| *slot = plugin.clone()).is_some()) else { return };
      st.evict(&prev);
    }
    st.by_path.entry(path).and_modify(|(slot, refs)| (*slot, *refs) = (plugin.clone(), *refs + 1)).or_insert((plugin, 1));
  }
}
type PrevalidatedWasmMap = Arc<Mutex<HashMap<(Vec<String>, Option<String>, String), (u64, PathBuf, WasmPluginManifest)>>>;
type VerifiedBootWasmMap = Arc<Mutex<HashMap<PathBuf, VerifiedWasmBundle>>>;
impl WasmSpawnerState {
  pub fn new(loader: Option<WasmPluginLoader>, base_dir: Option<PathBuf>, preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>) -> Self {
    Self::with_registry(loader, base_dir, Arc::new(WasmManifestRegistry::from_map((*preloaded_manifests).clone())))
  }
  pub(crate) fn with_registry(loader: Option<WasmPluginLoader>, base_dir: Option<PathBuf>, manifest_registry: Arc<WasmManifestRegistry>) -> Self {
    Self {
      loader: Arc::new(loader.map_or_else(tokio::sync::OnceCell::new, tokio::sync::OnceCell::from)),
      profile: WasmResourceProfile::Minimal,
      plugins: WasmPluginTable::default(),
      base_dir,
      manifest_registry,
      cli_inject: Arc::from([]),
      active_revision: Arc::new(AtomicU64::new(0)),
      prevalidated: Default::default(),
      verified_boot: Default::default(),
    }
  }
  pub(crate) fn with_boot_state(mut self, cli_inject: Vec<String>, verified: HashMap<PathBuf, VerifiedWasmBundle>) -> Self {
    (self.cli_inject, *lock(&self.verified_boot)) = (Arc::from(cli_inject), verified);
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
  pub(crate) fn verified_manifests(&self) -> HashMap<PathBuf, Option<WasmPluginManifest>> {
    lock(&self.verified_boot).iter().map(|(p, b)| (p.clone(), b.manifest.clone())).collect()
  }
  pub fn loader(&self) -> Result<WasmPluginLoader, CoreError> {
    if let Some(l) = self.loader.get() {
      return Ok(l.clone());
    }
    _ = self.loader.set(WasmPluginLoader::with_profile(self.profile).map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))?);
    self.loader.get().cloned().ok_or_else(|| cerr("WASM_LOADER_INIT_FAILED: loader cell empty"))
  }
}
#[doc(hidden)]
pub fn resolve_wasm_manifest_for_path(
  path: &Path, name: &str, decl: &ConfigValue, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded: Option<&WasmPluginManifest>, cli_inject: &[String],
) -> Result<WasmPluginManifest, (&'static str, String)> {
  resolve_wasm_manifest_with_sidecar_override((path, name, decl), (base_dir, None), loader, preloaded, None, cli_inject, false)
}
fn parse_fs_perms(v: &ConfigValue) -> Result<FsPermissionSet, CoreError> {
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
  match v {
    ConfigValue::Null => Ok(FsPermissionSet::ALL),
    ConfigValue::String(s) => one(s),
    ConfigValue::Array(xs) => xs.iter().try_fold(FsPermissionSet::NONE, |acc, x| Ok(acc | one(x.as_str().ok_or_else(|| fserr(format!("expected permission string, got {}", x.kind())))?)?)),
    _ => Err(fserr(format!("expected permission string or array, got {}", v.kind()))),
  }
}
fn check_config_depth(v: &ConfigValue, depth: usize) -> Result<(), CoreError> {
  if depth > crate::MAX_EVAL_DEPTH {
    return Err(fserr(format!("config nesting depth exceeds maximum of {}", crate::MAX_EVAL_DEPTH)));
  }
  match v {
    ConfigValue::Array(xs) => xs.iter().try_for_each(|x| check_config_depth(x, depth + 1)),
    ConfigValue::Object(es) => es.iter().try_for_each(|(_, x)| check_config_depth(x, depth + 1)),
    _ => Ok(()),
  }
}
pub fn parse_fs_intercept(spec: &ConfigValue) -> Result<FsIntercept, CoreError> {
  check_config_depth(spec, 0)?;
  let obj = match spec {
    ConfigValue::Null => return Ok(FsIntercept::unrestricted()),
    ConfigValue::String(root) => {
      let url = norm_fs_dir(root)?;
      return Ok(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url));
    }
    ConfigValue::Object(obj) => obj,
    _ => return Err(fserr(format!("expected null, string, or object, got {}", spec.kind()))),
  };
  let get_b = |ks: &[&str]| obj_get_any(obj, ks).map(|v| v.as_bool().ok_or_else(|| fserr(format!("`{}` must be a boolean, got {}", ks[0], v.kind())))).transpose();
  let get_s = |ks: &[&str]| obj_get_any(obj, ks).map(|v| v.as_str().ok_or_else(|| fserr(format!("`{}` must be a string, got {}", ks[0], v.kind())))).transpose();
  let base_url = get_s(&["base_url", "baseUrl"])?.map(norm_fs_dir).transpose()?;
  let false = get_b(&["deny_all", "denyAll", "deny"])? == Some(true) else { return Ok(deny_with_base(base_url)) };
  let norm_pfx = |raw: &str| -> Result<String, CoreError> {
    let t = raw.trim();
    if t.is_empty() || cordis_fs::is_scheme_only(t) || t.contains("://") { Ok(t.to_owned()) } else { Ok(norm_fs_dir(t)?.as_str().to_owned()) }
  };
  let (readonly, raw_perms) = (get_b(&["readonly", "readOnly", "read_only"])? == Some(true), obj_get_any(obj, &["permissions"]));
  let has_explicit_perms = raw_perms.is_some() || readonly;
  let perms = raw_perms.map_or(Ok(if readonly { FsPermissionSet::READ_WATCH } else { FsPermissionSet::ALL }), parse_fs_perms)?;
  let has_base = base_url.is_some();
  let mut icpt = base_url.map_or_else(FsIntercept::unrestricted, |u| FsIntercept::unrestricted().with_base_url(u));
  icpt =
    if let Some(u) = get_s(&["root"])?.map(norm_fs_dir).transpose()? { if has_base { icpt.with_rule(u.as_str(), perms) } else { icpt.with_rule(u.as_str(), perms).with_base_url(u) } } else { icpt };
  icpt = if let Some(p) = get_s(&["prefix"])?.map(&norm_pfx).transpose()? { icpt.with_rule(p, perms) } else { icpt };
  icpt = if let Some(s) = get_s(&["scheme"])?.map(str::trim).filter(|s| !s.is_empty()) { icpt.with_scheme(s, perms) } else { icpt };
  let raw_rules = obj_get_any(obj, &["rules"]);
  if let Some(rv) = raw_rules {
    for r in rv.as_array().ok_or_else(|| fserr(format!("`rules` must be an array, got {}", rv.kind())))? {
      let ro = r.as_object_ref().ok_or_else(|| fserr(format!("rule must be an object, got {}", r.kind())))?;
      let pfx = ro.get("prefix").and_then(ConfigValue::as_str).ok_or_else(|| fserr("rule missing string `prefix`"))?;
      icpt = icpt.with_rule(norm_pfx(pfx)?, obj_get_any(ro, &["permissions"]).map(parse_fs_perms).transpose()?.unwrap_or(perms));
    }
  }
  if icpt.is_unrestricted() {
    let false = (raw_rules.is_some() || (has_explicit_perms && perms.is_empty())) else { return Ok(deny_with_base(icpt.base_url().cloned())) };
    icpt = if has_explicit_perms { icpt.with_rule("", perms) } else { icpt };
  }
  Ok(icpt)
}
fn check_required_bool(obj: &cordis_spec::ConfigObject, err: impl Fn(&dyn std::fmt::Display) -> CoreError) -> Result<(), CoreError> {
  match obj.get("required") {
    None | Some(ConfigValue::Bool(_) | ConfigValue::Null) => Ok(()),
    Some(v) => Err(err(&format!("`required` must be a boolean, got {}", v.kind()))),
  }
}
#[cfg(all(feature = "runtime", feature = "template", not(target_arch = "wasm32")))]
pub fn parse_template_intercept(spec: &ConfigValue) -> Result<TemplateInterceptMeta, CoreError> {
  let tplerr = |m: &dyn std::fmt::Display| CoreError::custom(format!("invalid intercept.template: {m}"));
  let raw = match spec {
    ConfigValue::String(ns) => ns.as_str(),
    ConfigValue::Object(obj) => {
      reject_unknown_keys(obj, &["namespace", "required"]).map_err(|e| tplerr(&e))?;
      check_required_bool(obj, tplerr)?;
      match (obj_get_any(obj, &["namespace"]), obj_get_any(obj, &["required"])) {
        (Some(v), _) => v.as_str().ok_or_else(|| tplerr(&format!("namespace must be a string, got {}", v.kind())))?,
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
  let logerr = |m: &dyn std::fmt::Display| CoreError::custom(format!("invalid intercept.logger: {m}"));
  let trim_name = |raw: &str| ensure(!raw.trim().is_empty(), || logerr(&"name must not be empty")).map(|()| raw.trim().to_owned());
  match spec {
    ConfigValue::String(name) => Ok(LoggerIntercept { name: Some(trim_name(name)?), level: None }),
    ConfigValue::Object(obj) => {
      reject_unknown_keys(obj, &["name", "level", "required"]).map_err(|e| logerr(&e))?;
      check_required_bool(obj, logerr)?;
      let name = obj_get_any(obj, &["name"]).map(|v| trim_name(v.as_str().ok_or_else(|| logerr(&format!("name must be a string, got {}", v.kind())))?)).transpose()?;
      let level = match obj_get_any(obj, &["level"]) {
        None => None,
        Some(ConfigValue::Int(n)) => Some(u8::try_from(*n).map_err(|_| logerr(&format!("level `{n}` out of range")))?),
        Some(ConfigValue::String(s)) => Some(LoggerLevel::parse(s).ok_or_else(|| logerr(&format!("unknown log level `{s}`")))?.as_u8()),
        Some(other) => return Err(logerr(&format!("level must be integer or string, got {}", other.kind()))),
      };
      Ok(LoggerIntercept { name, level })
    }
    _ => Err(logerr(&format!("expected string or object, got {}", spec.kind()))),
  }
}
pub fn load_wasm_manifest_file(path: &Path) -> Result<WasmPluginManifest, String> {
  let b = cordis_fs::read_bounded_bytes(path, MAX_MANIFEST_FILE_BYTES).map_err(|e| format!("read manifest {}: {e}", path.display()))?;
  let ext = path.extension().and_then(|e| e.to_str());
  let bad = |lbl: &str, e: &dyn std::fmt::Display| format!("invalid {lbl}manifest {}: {e}", path.display());
  let m: WasmPluginManifest = if ext.is_some_and(|e| e.eq_ignore_ascii_case("json")) {
    #[cfg(not(feature = "json"))]
    return Err(format!("JSON manifest {} requires the `json` feature", path.display()));
    #[cfg(feature = "json")]
    serde_json::from_slice(&b).map_err(|e| bad("JSON ", &e))?
  } else if ext.is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml")) {
    let doc =
      crate::yaml::parse_yaml_with_limits(std::str::from_utf8(&b).map_err(|e| format!("invalid UTF-8 in YAML manifest {}: {e}", path.display()))?, MAX_EVAL_NODES, MAX_MANIFEST_YAML_EXPANDED_BYTES);
    ensure(doc.errors.is_empty(), || bad("YAML ", &doc.errors.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")))?;
    crate::config::deserialize_config_value(&doc.value, false, false).map_err(|e| bad("YAML ", &e))?
  } else {
    cordis_package_wasm::decode_postcard(&b).map_err(|e| bad("postcard ", &e))?
  };
  m.validate().map_err(|e| bad("", &e))?;
  Ok(m)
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
  let mut per_plugin: HashMap<String, [HashSet<String>; 7]> = HashMap::new();
  let mut merge_for_key = |k: &str, m: &WasmPluginManifest, add_cli: bool| {
    let false = k.is_empty() else { return };
    let acc = per_plugin.entry(k.to_owned()).or_default();
    acc
      .iter_mut()
      .zip([&m.inject, &m.allowed_events, &m.allowed_outbound_hosts, &m.allowed_env, &m.allowed_kv_stores, &m.allowed_variables, &m.allowed_provides])
      .for_each(|(d, s)| d.extend(s.iter().cloned()));
    (add_cli && m.signature.is_none() && !signed_keys.contains(k)).then(|| acc[0].extend(cli_inject.iter().cloned()));
  };
  _ = walk_wasm_decls(effective_tree, |decl, _| -> Result<(), ()> {
    let stem = is_wasm_path(decl_name(decl)).then(|| wasm_stem(decl_name(decl))).flatten();
    if let Ok(m) = parse_decl_wasm_manifest(decl)
      && !verified_keys.contains(m.name.trim())
    {
      let key = m.name.trim();
      merge_for_key(key, &m, true);
      stem.filter(|&s| s != key && !verified_keys.contains(s)).into_iter().for_each(|s| merge_for_key(s, &m, true));
    }
    if let Some(spec_id) = decl.spec_id().map(str::trim).filter(|s| !s.is_empty())
      && let Some(m) = wasm_manifests.get(spec_id)
      && m.name.trim().is_empty()
      && !verified_keys.contains(spec_id)
      && let Some(s) = stem.filter(|&s| !verified_keys.contains(s))
    {
      merge_for_key(s, m, true);
    }
    Ok(())
  });
  wasm_manifests.iter().for_each(|(ik, m)| {
    let (mn, ik) = (m.name.trim(), ik.trim());
    (!verified_keys.contains(mn) && !verified_keys.contains(ik)).then(|| _ = (merge_for_key(mn, m, true), (ik != mn).then(|| merge_for_key(ik, m, true))));
  });
  verified_sidecars.iter().for_each(|(dk, sc)| {
    let sn = sc.name.trim();
    _ = (merge_for_key(sn, sc, false), dk.as_deref().map(str::trim).filter(|k| !k.is_empty() && *k != sn).into_iter().for_each(|dk| merge_for_key(dk, sc, false)));
  });
  let ceilings = per_plugin
    .into_iter()
    .map(|(plugin, [inject, events, hosts, mut env, kv, vars, provides])| {
      env.retain(|k| env_allow.contains(k.as_str()));
      let caps = cordis_package_wasm::WasmCapabilitySet::deny_all()
        .with_allowed_inject(inject)
        .with_allowed_events(events)
        .with_allowed_env(env)
        .with_allowed_kv_stores(kv)
        .with_allowed_variables(vars)
        .with_allowed_provides(provides);
      Ok((plugin, if hosts.is_empty() { caps } else { caps.with_allowed_outbound_hosts(hosts).map_err(|e| e.to_string())? }))
    })
    .collect::<Result<HashMap<_, _>, String>>()?;
  Ok(cordis_package_wasm::WasmCapabilityCeilingPolicy::per_plugin(ceilings))
}
fn build_object_schema(lenient: bool, fields: &[(&str, F, bool, Option<&str>)]) -> SchemaType {
  let base = if lenient { SchemaType::object().lenient() } else { SchemaType::object() };
  fields
    .iter()
    .fold(base, |b, &(n, ty, req, desc)| {
      let b = b.field(n, ty.ty(), req);
      if let Some(d) = desc { b.with_description(d) } else { b }
    })
    .build()
}
fn builtin_schemas() -> &'static [SchemaType; 2] {
  static SCHEMAS: LazyLock<[SchemaType; 2]> = LazyLock::new(|| {
    let arr_of = |t: SchemaType| SchemaType::array(t).build();
    let plugin_spec = build_object_schema(
      true,
      &[
        ("id", F::Str, false, Some("Unique plugin instance identifier")),
        ("name", F::Str, true, Some("Built-in @cordisjs/* service name or .wasm plugin path")),
        ("fs_root", F::Str, false, Some("Confined filesystem root for WASM plugin")),
        ("disabled", F::Bool, false, Some("Disable this plugin entry")),
        ("config", F::AnyObj, false, Some("Plugin or service configuration object")),
        ("limits", F::AnyObj, false, Some("WASM resource limit overrides")),
        ("wasi", F::AnyObj, false, Some("WASI capability policy")),
        ("inject", F::Inject, false, Some("Host services injected into the plugin")),
        ("profile", F::Enum(&["minimal", "standard", "polyglot"]), false, None),
      ],
    );
    let plugin_build = build_object_schema(
      true,
      &[
        ("source", F::Str, true, Some("Plugin source directory")),
        ("sign_key", F::Str, false, Some("ML-DSA-65 signing secret key path")),
        ("output", F::Str, true, Some("Output .wasm artifact path")),
        ("artifact", F::Str, false, Some("Intermediate built .wasm artifact path")),
        ("id", F::Str, false, None),
        ("toolchain", F::Enum(&["auto", "rust"]), false, None),
        ("world", F::Enum(&["plugin", "wasi-http", "wasi-cloud"]), false, None),
        ("watch", F::StrOrArr, false, Some("Glob patterns relative to `source` to watch for rebuilds")),
        ("watch_ignore", F::StrOrArr, false, None),
        ("ignore_dirs", F::StrOrArr, false, None),
        ("watch_extensions", F::StrOrArr, false, None),
        ("build", F::StrOrArr, false, None),
      ],
    );
    let cordis_yml = [
      ("plugins", arr_of(plugin_spec.clone()), "Plugin and service declarations"),
      ("wasm_plugins", arr_of(plugin_spec), "WASM plugin declarations"),
      ("builds", arr_of(plugin_build.clone()), "WASM plugin build targets"),
      ("plugin_builds", arr_of(plugin_build), "WASM plugin build targets"),
    ]
    .into_iter()
    .fold(SchemaType::object().lenient(), |b, (n, ty, d)| b.field(n, ty, false).with_description(d))
    .build();
    let env = build_object_schema(
      true,
      &[
        ("mode", F::Str, false, Some("Environment mode name (e.g. development, production)")),
        ("env_dir", F::Str, false, Some("Directory containing .env files")),
        ("env_file_path", F::StrArr, false, Some("Explicit .env file paths")),
        ("env_prefix", F::StrArr, false, Some("Allowed environment variable prefixes")),
      ],
    );
    [cordis_yml, env]
  });
  &SCHEMAS
}
fn parse_field_schema(v: &ConfigValue) -> Result<WasmConfigFieldSchema, String> {
  let parse_ty = |s: &str| WasmConfigFieldType::parse(s).ok_or_else(|| format!("unknown config_schema field type `{}`", s.trim().to_ascii_lowercase()));
  match v {
    ConfigValue::String(s) => Ok(WasmConfigFieldSchema::optional(parse_ty(s)?)),
    ConfigValue::Object(o) => {
      reject_unknown_keys(o, &["type", "required", "secret", "default"]).map_err(|e| format!("config_schema field: {e}"))?;
      let ty = o.get("type").and_then(ConfigValue::as_str).ok_or_else(|| "config_schema field: missing or non-string `type`".to_owned())?;
      let bool_f = |k: &str| match o.get(k) {
        None | Some(ConfigValue::Null) => Ok(false),
        Some(ConfigValue::Bool(b)) => Ok(*b),
        Some(other) => Err(format!("config_schema field: `{k}` must be a boolean, got {}", other.kind())),
      };
      let mut s = if bool_f("required")? { WasmConfigFieldSchema::required(parse_ty(ty)?) } else { WasmConfigFieldSchema::optional(parse_ty(ty)?) };
      (s.secret, s.default) = (bool_f("secret")?, o.get("default").cloned());
      Ok(s)
    }
    _ => Err("expected type string or field schema object".into()),
  }
}
fn parse_config_schema(v: &ConfigValue) -> Result<WasmConfigSchema, String> {
  let obj = v.as_object_ref().ok_or_else(|| "config_schema must be an object".to_owned())?;
  let mut schema = WasmConfigSchema::new();
  if let Some(fields) = obj.get("fields").and_then(ConfigValue::as_object_ref) {
    schema.strict = obj.get("strict").map(|v| v.as_bool().ok_or_else(|| "config_schema `strict` must be a boolean".to_owned())).transpose()?.unwrap_or(false);
    fields.iter().try_for_each(|(k, fv)| Ok::<_, String>(_ = schema.fields.insert(k.clone(), parse_field_schema(fv)?)))?;
  } else {
    obj.iter().try_for_each(|(k, e)| match e {
      ConfigValue::Bool(b) if k == "strict" => (schema.strict = *b, Ok::<_, String>(())).1,
      _ => Ok(_ = schema.fields.insert(k.clone(), parse_field_schema(e).map_err(|err| format!("config_schema field `{k}`: {err}"))?)),
    })?;
  }
  Ok(schema)
}
fn resolve_decl_wasm_manifest_with_sidecar(
  decl: &ConfigValue, sidecar: Option<(PathBuf, WasmPluginManifest)>, sig_signed: bool, detached_sig: Option<&Path>, ignore_decl_id: bool,
) -> Result<WasmPluginManifest, CoreError> {
  let spec = decl_name(decl);
  let logical = decl.spec_id().filter(|_| !ignore_decl_id).map(str::trim).filter(|s| !s.is_empty()).or_else(|| is_wasm_path(spec).then(|| wasm_stem(spec)).flatten()).unwrap_or(spec).to_owned();
  let (mut m, signed, sc_path) = sidecar.map_or_else(|| (WasmPluginManifest::new(logical.clone()), sig_signed, None), |(p, m)| (m.clone(), m.signature.is_some() || sig_signed, Some(p)));
  let obj = decl.as_object_ref();
  let get_str = |keys: &[&str]| -> Result<Option<String>, CoreError> {
    obj.and_then(|o| obj_get_any(o, keys)).map(|v| v.as_str().map(str::to_owned).ok_or_else(|| merr(spec, format!("expected string for `{}`, got {}", keys[0], v.kind())))).transpose()
  };
  fn deser<T: serde::de::DeserializeOwned>(obj: Option<&cordis_spec::ConfigObject>, key: &str, norm: bool, skip_null: bool, spec: &str) -> Result<Option<T>, CoreError> {
    obj.and_then(|o| obj_get_any(o, &[key])).map(|v| crate::config::deserialize_config_value(v, norm, skip_null).map_err(|e| merr(spec, e))).transpose()
  }
  let sig_suffix = detached_sig.map_or_else(String::new, |p| format!(" (detached signature {})", p.display()));
  let deny = |k: &str| {
    sc_path
      .as_ref()
      .map_or_else(|| merr(spec, format!("inline `{k}` cannot alter signed plugin{sig_suffix}")), |p| merr(spec, format!("inline `{k}` cannot alter signed sidecar {}{sig_suffix}", p.display())))
  };
  let apply_set = |k: &str, v: HashSet<String>, dst: &mut HashSet<String>| -> Result<(), CoreError> {
    ensure(!(signed && v != *dst), || deny(k))?;
    Ok(_ = (!signed).then(|| *dst = v))
  };
  if let Some(o) = obj {
    obj_get_any(o, &["inject"]).map_or(Ok(()), |v| apply_set("inject", parse_inject_set(v).map_err(|e| merr(spec, e))?, &mut m.inject))?;
    for (k, keys, dst) in [
      ("events", &["events", "allowed_events", "allowedEvents"][..], &mut m.allowed_events),
      ("allowed_outbound_hosts", &["allowed_outbound_hosts", "allowedOutboundHosts"], &mut m.allowed_outbound_hosts),
      ("allowed_env", &["allowed_env", "allowedEnv"], &mut m.allowed_env),
      ("allowed_kv_stores", &["allowed_kv_stores", "allowedKvStores"], &mut m.allowed_kv_stores),
      ("allowed_variables", &["allowed_variables", "allowedVariables"], &mut m.allowed_variables),
      ("allowed_provides", &["allowed_provides", "allowedProvides"], &mut m.allowed_provides),
    ] {
      obj_get_any(o, keys).map_or(Ok(()), |v| apply_set(k, parse_str_or_vec_set(v).map_err(|e| merr(spec, e))?, dst))?;
    }
    if o.get("intercept").and_then(ConfigValue::as_object).is_some_and(|ic| ic.iter().any(|(k, _)| k == "std:template" || k == "template")) {
      ensure(!signed || m.inject.contains("std:template"), || deny("intercept.template"))?;
      (!signed).then(|| m.inject.insert("std:template".to_owned()));
    }
  }
  fn apply_opt<T: PartialEq>(k: &str, val: Option<T>, dst: &mut Option<T>, signed: bool, fill: bool, deny: &impl Fn(&str) -> CoreError) -> Result<(), CoreError> {
    let Some(v) = val else { return Ok(()) };
    ensure(!(signed && dst.as_ref() != Some(&v) && !(fill && dst.is_none())), || deny(k))?;
    (*dst = Some(v), Ok(())).1
  }
  apply_opt("fs_root", get_str(&["fs_root", "fsRoot"])?, &mut m.fs_root, signed, false, &deny)?;
  apply_opt("profile", get_str(&["profile"])?.map(|s| WasmResourceProfile::parse(&s).ok_or_else(|| merr(spec, format!("unknown profile `{s}`")))).transpose()?, &mut m.profile, signed, false, &deny)?;
  apply_opt("limits", deser(obj, "limits", true, true, spec)?, &mut m.limits, signed, false, &deny)?;
  apply_opt("wasi", deser(obj, "wasi", false, true, spec)?, &mut m.wasi, signed, false, &deny)?;
  let cfg_schema = obj.and_then(|o| obj_get_any(o, &["config_schema", "configSchema"])).map(|v| parse_config_schema(v).map_err(|e| merr(spec, e))).transpose()?;
  apply_opt("config_schema", cfg_schema, &mut m.config_schema, signed, false, &deny)?;
  apply_opt("signature", deser(obj, "signature", false, false, spec)?, &mut m.signature, signed, false, &deny)?;
  if let Some(v) = obj.and_then(|o| obj_get_any(o, &["max_provided_services", "maxProvidedServices"])) {
    let n = v.as_i64().and_then(|i| usize::try_from(i).ok()).ok_or_else(|| merr(spec, "max_provided_services must be a non-negative integer"))?;
    ensure(!(signed && m.limits.as_ref().and_then(|l| l.max_provided_services) != Some(n)), || deny("max_provided_services"))?;
    m.limits.get_or_insert_with(Default::default).max_provided_services = Some(n);
  }
  if let Some(raw) = get_str(&["blake3", "expected_blake3"])? {
    parse_blake3_hex(&raw).map_err(|e| merr(spec, e))?;
    apply_opt("blake3", Some(raw.trim().to_ascii_lowercase()), &mut m.expected_blake3, signed, true, &deny)?;
  }
  m.name.trim().is_empty().then(|| m.name = logical);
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
  (name, decl): (&str, &ConfigValue), loader: &WasmPluginLoader, preloaded: Option<&WasmPluginManifest>, disk_sidecar: Option<(PathBuf, WasmPluginManifest)>, detached_sig: Option<&Path>,
  cli_inject: &[String], ignore_decl_id: bool,
) -> Result<WasmPluginManifest, (&'static str, String)> {
  finalize_wasm_manifest((name, decl), Some(loader), preloaded, disk_sidecar, cli_inject, detached_sig.map(Path::to_path_buf), (false, ignore_decl_id))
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
  let res = canon_base.map_or_else(|| canonicalize_confined(base, &base.join(&rel), false), |cb| cordis_fs::canonicalize_under_canon_root(cb, &cb.join(&rel), false));
  res.map_err(|e| match e {
    ConfineError::BaseIo(io) => format!("canonicalize {}: {io}", base.display()),
    ConfineError::TargetIo(io) => format!("canonicalize `{spec}`: {io}"),
    ConfineError::Escapes => format!("`{spec}` escapes {}", base.display()),
  })
}
fn resolve_wasm_manifest_with_sidecar_override(
  (path, name, decl): (&Path, &str, &ConfigValue), (base_dir, canon_base): (Option<&Path>, Option<&Path>), loader: Option<&WasmPluginLoader>, preloaded: Option<&WasmPluginManifest>,
  verified_sidecar: Option<Option<&WasmPluginManifest>>, cli_inject: &[String], ignore_decl_id: bool,
) -> Result<WasmPluginManifest, (&'static str, String)> {
  let (disk, detached_sig) = match verified_sidecar {
    Some(Some(vs)) => (Some((path.to_path_buf(), vs.clone())), vs.signature.is_none().then(|| cordis_package_wasm::wasm_signature_sidecar_path(path))),
    Some(None) => (None, Some(cordis_package_wasm::wasm_signature_sidecar_path(path))),
    None => probe_confined_sidecars(path, base_dir, canon_base).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?,
  };
  finalize_wasm_manifest((name, decl), loader, preloaded, disk, cli_inject, detached_sig, (verified_sidecar.is_some(), ignore_decl_id))
}
pub(crate) fn prepare_wasm_decl_with_verified(
  decl: &ConfigValue, name: &str, base: (Option<&Path>, Option<&Path>), loader: Option<&WasmPluginLoader>, manifest_registry: &WasmManifestRegistry,
  verified_manifests: &HashMap<PathBuf, Option<WasmPluginManifest>>, cli_inject: &[String],
) -> Result<(PathBuf, WasmPluginManifest), (&'static str, String)> {
  parse_decl_wasi_http_routes(decl).map_err(|e| herr("WASI_HTTP_ROUTE_INVALID", e))?;
  decl.get("config").map_or(Ok(()), |cfg| config_value_to_wire(cfg).map(|_| ()).map_err(|e| herr("WASM_CONFIG_ENCODE_FAILED", e)))?;
  let path = resolve_confined_wasm_path(name, base.0, base.1).map_err(|e| herr("WASM_PATH_OUTSIDE_BASE_DIR", e))?;
  let (preloaded, verified) = (manifest_registry.resolve(decl.spec_id(), name), verified_manifests.get(&path).map(Option::as_ref));
  let ignore_decl_id = decl.spec_id().is_some_and(|id| manifest_registry.is_synthetic_cli_id(id));
  let manifest = resolve_wasm_manifest_with_sidecar_override((&path, name, decl), base, loader, preloaded, verified, cli_inject, ignore_decl_id)?;
  Ok((path, manifest))
}
fn norm_fs_dir(raw: &str) -> Result<Url, CoreError> {
  let t = raw.trim();
  ensure(!t.is_empty(), || fserr("empty path"))?;
  let mut url = resolve_path(PathInput::from(t), None).map_err(|e| fserr(format!("invalid path `{t}`: {e}")))?;
  _ = (url.set_query(None), url.set_fragment(None), (!url.path().ends_with('/')).then(|| url.set_path(&format!("{}/", url.path()))));
  Ok(url)
}
fn resolve_worker_wasm_profile(
  explicit: Option<cordis_package_wasm::WasmResourceProfile>, effective_tree: &[ConfigValue], wasm_manifests: &WasmManifestRegistry, verified_sidecars: &[(Option<String>, WasmPluginManifest)],
) -> cordis_package_wasm::WasmResourceProfile {
  use cordis_package_wasm::WasmResourceProfile as P;
  let None = explicit else { return explicit.unwrap_or(P::Minimal) };
  let rank = |p| match p {
    P::Minimal => 0u8,
    P::Standard => 1,
    P::Polyglot => 2,
  };
  let verified_keys: HashSet<&str> = verified_sidecars.iter().flat_map(|(dk, sc)| [Some(sc.name.trim()), dk.as_deref().map(str::trim)]).flatten().filter(|k| !k.is_empty()).collect();
  let mut hi = verified_sidecars
    .iter()
    .map(|(_, m)| m)
    .chain(wasm_manifests.all_manifests().filter(|(ik, m)| !verified_keys.contains(m.name.trim()) && !verified_keys.contains(ik.trim())).map(|(_, m)| m))
    .filter_map(|m| m.profile)
    .max_by_key(|&p| rank(p))
    .unwrap_or(P::Minimal);
  _ = walk_wasm_decls(effective_tree, |decl, es| -> Result<(), ()> {
    let name = decl_name(decl);
    let spec_id = decl.spec_id().map(str::trim).filter(|s| !s.is_empty());
    let stem = is_wasm_path(name).then(|| wasm_stem(name)).flatten();
    if !spec_id.is_some_and(|id| verified_keys.contains(id)) && !stem.is_some_and(|s| verified_keys.contains(s)) {
      es.get("profile").and_then(ConfigValue::as_str).and_then(P::parse).filter(|&p| rank(p) > rank(hi)).into_iter().for_each(|p| hi = p);
    }
    Ok(())
  });
  hi
}
fn detached_sig_suffix(det: Option<&Path>) -> String {
  det.map_or_else(String::new, |p| format!(" (detached signature {})", p.display()))
}
fn finalize_wasm_manifest(
  (name, decl): (&str, &ConfigValue), loader: Option<&WasmPluginLoader>, preloaded: Option<&WasmPluginManifest>, disk_sidecar: Option<(PathBuf, WasmPluginManifest)>, cli_inject: &[String],
  detached_sig: Option<PathBuf>, (disk_verified, ignore_decl_id): (bool, bool),
) -> Result<WasmPluginManifest, (&'static str, String)> {
  let sig_for = |m: &WasmPluginManifest, is_disk: bool| {
    if m.signature.is_some() { (true, None) } else { detached_sig.as_ref().map_or((is_disk && disk_verified, None), |p| (true, Some(p.clone()))) }
  };
  let (effective_sidecar, (is_signed, det_path)) = match (disk_sidecar, preloaded) {
    (Some((sp, sc)), Some(pm)) => match sig_for(&sc, true) {
      (true, det) => {
        ensure(*pm == sc, || herr("INVALID_WASM_MANIFEST", format!("manifest for `{name}` cannot alter signed sidecar {}{}", sp.display(), detached_sig_suffix(det.as_deref()))))?;
        (Some((sp, sc)), (true, det))
      }
      (false, _) => (Some((PathBuf::from("<cli-manifest>"), pm.clone())), sig_for(pm, false)),
    },
    (Some((sp, sc)), None) => {
      let sig = sig_for(&sc, true);
      (Some((sp, sc)), sig)
    }
    (None, Some(pm)) => (Some((PathBuf::from("<cli-manifest>"), pm.clone())), sig_for(pm, false)),
    (None, None) => (None, (detached_sig.is_some(), detached_sig)),
  };
  let mut manifest = resolve_decl_wasm_manifest_with_sidecar(decl, effective_sidecar, is_signed, det_path.as_deref(), ignore_decl_id).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
  if !is_signed && manifest.signature.is_none() && !cli_inject.is_empty() {
    manifest.inject.extend(cli_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned));
    manifest.validate().map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
  }
  manifest.config_schema.as_ref().map_or(Ok(()), |s| validate_decl_wasm_config(name, decl.get("config"), s).map_err(|e| herr("INVALID_WASM_CONFIG", e)))?;
  loader.map_or(Ok(()), |l| validate_manifest_policy(l, &manifest).map(|_| ()).map_err(|e| herr("WASM_POLICY_DENIED", e)))?;
  Ok(manifest)
}
pub fn parse_decl_wasi_http_routes(decl: &ConfigValue) -> Result<Vec<DeclarativeWasiHttpRoute>, CoreError> {
  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum RawRoute {
    Str(String),
    Obj {
      #[serde(default)]
      method: Option<String>,
      #[serde(default)]
      path: Option<String>,
      #[serde(default, alias = "maxBodyBytes")]
      max_body_bytes: Option<usize>,
    },
  }
  #[derive(serde::Deserialize)]
  #[serde(untagged)]
  enum RawRoutes {
    Many(Vec<RawRoute>),
    One(RawRoute),
  }
  let Some(raw) = [Some(decl), decl.get("manifest")].into_iter().flatten().find_map(|v| ["routes", "http_routes", "httpRoutes"].into_iter().find_map(|k| v.get(k))) else { return Ok(Vec::new()) };
  let items = match crate::runtime::decode_cv::<Option<RawRoutes>>(raw).map_err(|e| cerr(format!("WASI_HTTP_ROUTE_INVALID: {e}")))? {
    None => return Ok(Vec::new()),
    Some(RawRoutes::Many(xs)) => xs,
    Some(RawRoutes::One(x)) => vec![x],
  };
  items
    .into_iter()
    .map(|item| {
      let (method_raw, path_raw, max_body_bytes) = match item {
        RawRoute::Str(s) => {
          let t = s.trim();
          t.split_once(char::is_whitespace).map_or(("GET".to_owned(), t.to_owned(), 0), |(m, p)| (m.trim().to_owned(), p.trim().to_owned(), 0))
        }
        RawRoute::Obj { method, path, max_body_bytes } => {
          (method.as_deref().map(str::trim).filter(|m| !m.is_empty()).unwrap_or("GET").to_owned(), path.as_deref().map(str::trim).unwrap_or_default().to_owned(), max_body_bytes.unwrap_or(0))
        }
      };
      let method = canonical_http_method(&method_raw).ok_or_else(|| cerr(format!("WASI_HTTP_ROUTE_INVALID: unsupported HTTP method `{method_raw}`")))?;
      ensure(!path_raw.is_empty() && path_raw.starts_with('/') && !path_raw.contains('\0'), || cerr(format!("WASI_HTTP_ROUTE_INVALID: route path `{path_raw}` must start with `/`")))?;
      Ok(DeclarativeWasiHttpRoute { method: method.to_owned(), path: path_raw, max_body_bytes })
    })
    .collect()
}
pub(crate) fn wrap_component_with_wasi_http_routes(inner: CoreComponent, observer: WasmPluginObserver, routes: &[DeclarativeWasiHttpRoute]) -> Result<CoreComponent, CoreError> {
  let false = routes.is_empty() else { return Ok(inner) };
  #[cfg(not(feature = "server"))]
  {
    let _ = (inner, observer);
    Err(cerr("WASI_HTTP_SERVER_DISABLED: declarative WASI HTTP routes require the `server` feature"))
  }
  #[cfg(feature = "server")]
  {
    use cordis_core::{EffectOutput, FiberOptions};
    let (inject, routes_arc) = (merge_component_inject(inner.inject_deps(), Inject::from_names([crate::runtime::WASM_HTTP_BRIDGE_SERVICE])), Arc::<[DeclarativeWasiHttpRoute]>::from(routes.to_vec()));
    Ok(
      CoreComponent::from_executor(Arc::new(move |ctx, raw_cfg| {
        let (inner, observer, routes_arc) = (inner.clone(), observer.clone(), Arc::clone(&routes_arc));
        Box::pin(async move {
          let child = ctx.use_component_with(inner, raw_cfg, FiberOptions::default())?;
          child.await_active().await?;
          let mount_res: Result<(), CoreError> = (|| {
            let handle = observer.latest_handle().ok_or_else(|| cerr("WASI_HTTP_HANDLE_MISSING: plugin did not produce an active handle"))?;
            ensure(handle.world() == cordis_package_wasm::WasmComponentWorld::WasiHttpProxy, || cerr("WASI_HTTP_WORLD_MISMATCH: declarative HTTP routes require a wasi:http/proxy component"))?;
            let bridge = ctx
              .get_named::<cordis_package_wasm::bridges::WasmHttpBridge>(crate::runtime::WASM_HTTP_BRIDGE_SERVICE)
              .ok_or_else(|| cerr("WASI_HTTP_BRIDGE_MISSING: @cordisjs/server is not active"))?;
            routes_arc.iter().try_for_each(|r| {
              bridge
                .mount_wasi_http_route(&ctx, &r.method, r.path.clone(), handle.clone(), r.max_body_bytes)
                .map(|_| ())
                .map_err(|e| cerr(format!("WASI_HTTP_ROUTE_MOUNT_FAILED: {} {}: {e}", r.method, r.path)))
            })
          })();
          let Ok(()) = mount_res else { return (_ = child.dispose().await, mount_res.map(|()| EffectOutput::None)).1 };
          Ok(EffectOutput::async_disposer(move || Box::pin(async move { (_ = child.dispose().await, Ok(())).1 })))
        })
      }))
      .with_name("wasm:wasi-http")
      .with_inject(inject),
    )
  }
}
pub(crate) fn walk_config_objects<'a, E>(v: &'a ConfigValue, extra_keys: &[&str], visit: &mut impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject, bool) -> Result<(), E>) -> Result<(), E> {
  fn inner<'a, E>(
    v: &'a ConfigValue, extra_keys: &[&str], anc_dis: bool, depth: usize, visit: &mut impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject, bool) -> Result<(), E>,
  ) -> Result<(), E> {
    let true = depth < MAX_EVAL_DEPTH else { return Ok(()) };
    match v {
      ConfigValue::Array(xs) => xs.iter().try_for_each(|i| inner(i, extra_keys, anc_dis, depth + 1, visit)),
      ConfigValue::Object(es) => {
        let dis = anc_dis || matches!(es.get("disabled"), Some(ConfigValue::Bool(true)));
        let cfg = (es.get("name").and_then(ConfigValue::as_str) == Some("@cordisjs/group")).then(|| es.get("config")).flatten();
        cfg.into_iter().chain(extra_keys.iter().filter_map(|&k| es.get(k))).try_for_each(|sub| inner(sub, extra_keys, dis, depth + 1, visit))?;
        visit(v, es, dis)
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
    let (expected, actual) = (parse_blake3_hex(hex)?, cordis_integrity::blake3_hash(wasm_bytes));
    let true = actual == expected else { return Err(WasmHostError::DigestMismatch { expected, actual }) };
  }
  let false = (envelope.body.manifest_digest.is_none() && manifest.is_some_and(WasmPluginManifest::has_policy_overrides)) else {
    return Err(WasmHostError::InvalidManifest(format!("signed wasm plugin {} has sidecar manifest policy overrides not bound by manifest_digest", wp.display())));
  };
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
struct BootSidecarLoader<'a> {
  cfg_dir: &'a Path,
  canon_cfg: Option<PathBuf>,
  trust_store: &'a cordis_package_wasm::TrustStore,
  max_wasm_bytes: usize,
  verified_boot: HashMap<PathBuf, VerifiedWasmBundle>,
  unsigned_paths: HashSet<PathBuf>,
}
impl BootSidecarLoader<'_> {
  fn load(&mut self, raw: &str, explicit_id: Option<&str>, preloaded: Option<&WasmPluginManifest>) -> Result<Option<PathBuf>, String> {
    let canon_cfg = match &self.canon_cfg {
      Some(c) => c.as_path(),
      None => self.canon_cfg.insert(std::fs::canonicalize(self.cfg_dir).map_err(|e| format!("failed to canonicalize wasm sidecar base directory {}: {e}", self.cfg_dir.display()))?).as_path(),
    };
    let wp = cordis_fs::resolve_relative_path(self.cfg_dir, normalize_wasm_specifier(raw));
    let (canon_dir, target) = confine_sidecar_with_canon(&wp, Some(self.cfg_dir), Some(canon_cfg), false)?;
    let expected_canon = canon_dir.as_deref().and_then(|cb| cordis_fs::normalize_confined_rel_path(target).map(|r| cb.join(r)));
    let has_preloaded_sig = preloaded.is_some_and(|m| m.signature.is_some());
    let verify_err = |msg: &dyn std::fmt::Display| format!("wasm signature verification failed for {}: {msg}", wp.display());
    let conflict_err = |sp: &Path, det: Option<&Path>| verify_err(&format!("preloaded manifest conflicts with signed sidecar {}{}", sp.display(), detached_sig_suffix(det)));
    if let Some(ref key_path) = expected_canon {
      if let Some(existing) = self.verified_boot.get(key_path) {
        let baseline = if let Some(ref sp) = existing.manifest_path {
          if preloaded.is_some_and(|pm| existing.manifest.as_ref() != Some(pm)) {
            let det = existing.manifest.as_ref().is_some_and(|m| m.signature.is_none()).then(|| cordis_package_wasm::wasm_signature_sidecar_path(&wp));
            return Err(conflict_err(sp, det.as_deref()));
          }
          existing.manifest.as_ref()
        } else {
          preloaded
        };
        let expected_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&wp, None, baseline, explicit_id);
        if let Some(exp) = expected_name.as_deref().filter(|&n| existing.envelope.body.plugin_name.as_deref() != Some(n)) {
          return Err(verify_err(&WasmHostError::PluginNameMismatch { expected: exp.to_owned(), actual: existing.envelope.body.plugin_name.clone() }));
        }
        if existing.manifest_path.is_none() && baseline != existing.manifest.as_ref() {
          verify_wasm_bundle_envelope(self.trust_store, &wp, &existing.wasm_bytes, &existing.envelope, baseline, expected_name.as_deref(), ManifestCheckMode::WithFallback)
            .map_err(|e| verify_err(&e))?;
        }
        return Ok(Some(key_path.clone()));
      }
      let false = (!has_preloaded_sig && self.unsigned_paths.contains(key_path)) else { return Ok(None) };
    }
    let Some(bundle) =
      read_confined_wasm_bundle_if_signed(target, canon_dir.as_deref(), self.max_wasm_bytes, crate::MAX_SIGNATURE_FILE_BYTES, MAX_MANIFEST_FILE_BYTES, has_preloaded_sig).map_err(|e| e.to_string())?
    else {
      expected_canon.filter(|_| !has_preloaded_sig).into_iter().for_each(|kp| _ = self.unsigned_paths.insert(kp));
      return Ok(None);
    };
    let disk_sidecar = decode_optional_sidecar(bundle.manifest_path.as_deref(), bundle.manifest_bytes.as_deref())?;
    let baseline = disk_sidecar.as_ref().map(|(_, m)| m.clone()).or_else(|| preloaded.cloned());
    let Some(envelope) =
      decode_bundle_envelope(bundle.sig_bytes.as_deref(), baseline.as_ref()).map_err(|e| format!("failed to decode wasm signature {}: {e}", bundle.sig_path.as_deref().unwrap_or(&wp).display()))?
    else {
      return Ok(None);
    };
    if let Some((sp, sc)) = &disk_sidecar
      && preloaded.is_some_and(|pm| pm != sc)
    {
      return Err(conflict_err(sp, bundle.sig_path.as_deref()));
    }
    let expected_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&wp, None, baseline.as_ref(), explicit_id);
    let v =
      verify_wasm_bundle_envelope(self.trust_store, &wp, &bundle.wasm_bytes, &envelope, baseline.as_ref(), expected_name.as_deref(), ManifestCheckMode::WithFallback).map_err(|e| verify_err(&e))?;
    let (manifest_digest, signer_key_id) = (baseline.as_ref().map(cordis_package_wasm::manifest_canonical_digest), v.signer_key_id.unwrap_or(envelope.key_id));
    let wasm_path = if canon_dir.is_some() { bundle.wasm_path } else { std::fs::canonicalize(&bundle.wasm_path).unwrap_or(bundle.wasm_path) };
    let b = VerifiedWasmBundle {
      wasm_path: wasm_path.clone(),
      wasm_bytes: bundle.wasm_bytes,
      digest: v.digest,
      signer_key_id,
      envelope,
      manifest_path: bundle.manifest_path,
      manifest: baseline,
      manifest_digest,
    };
    self.verified_boot.insert(wasm_path.clone(), b);
    Ok(Some(wasm_path))
  }
}
pub(crate) fn prepare_boot_wasm_policy(
  cfg: &crate::config::WorkerConfig, wasm_manifests: &WasmManifestRegistry, cfg_dir: &Path, effective_tree: &[ConfigValue], trust_store: Option<&cordis_package_wasm::TrustStore>,
  max_wasm_bytes: usize,
) -> Result<BootWasmPolicy, String> {
  let (mut sidecar_manifests, mut signed_no_sidecar_keys, mut verified_boot) = (Vec::new(), HashSet::new(), HashMap::new());
  if let Some(store) = trust_store {
    let mut loader = BootSidecarLoader { cfg_dir, canon_cfg: None, trust_store: store, max_wasm_bytes, verified_boot: HashMap::new(), unsigned_paths: HashSet::new() };
    let mut record = |raw: &str, explicit_id: Option<&str>, preloaded: Option<&WasmPluginManifest>, decl_key: Option<String>| -> Result<(), String> {
      if let Some(path) = loader.load(raw, explicit_id, preloaded)?
        && let Some(bundle) = loader.verified_boot.get(&path)
      {
        if let Some(m) = &bundle.manifest {
          sidecar_manifests.push((decl_key, m.clone()));
        } else {
          signed_no_sidecar_keys.extend([decl_key.as_deref(), bundle.envelope.body.plugin_name.as_deref()].into_iter().flatten().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned));
        }
      }
      Ok(())
    };
    walk_wasm_decls(effective_tree, |decl, es| -> Result<(), String> {
      if let Some(name) = es.get("name").and_then(ConfigValue::as_str).filter(|n| cordis_package_wasm::is_wasm_path(n)) {
        let (spec_id, stem) = (decl.spec_id().map(str::trim).filter(|s| !s.is_empty()), wasm_stem(name).map(str::to_owned));
        let explicit_id = spec_id.filter(|id| !wasm_manifests.is_synthetic_cli_id(id));
        let preloaded = wasm_manifests.resolve(spec_id, name);
        record(name, explicit_id, preloaded, explicit_id.map(str::to_owned).or(stem))?;
      }
      Ok(())
    })?;
    verified_boot = loader.verified_boot;
  }
  let effective_profile = resolve_worker_wasm_profile(cfg.wasm_profile, effective_tree, wasm_manifests, &sidecar_manifests);
  let flat_manifests = wasm_manifests.to_flat_map();
  let capabilities = resolve_worker_wasm_capabilities_with_signed(&cfg.wasm_inject, &cfg.env_allow, effective_tree, &flat_manifests, &sidecar_manifests, &signed_no_sidecar_keys)?;
  Ok(BootWasmPolicy { effective_profile, capabilities, sidecar_manifests, verified_boot })
}
pub(crate) fn build_cli_wasm_inserts(
  wasm_plugins: &[String], wasm_manifests: &[String], wasm_inject: &[String], wasm_preopened_dirs: &[cordis_package_wasm::WasmWasiPreopenDir], base_dir: &Path, cfg_dir: &Path,
) -> Result<(Vec<ConfigValue>, WasmManifestRegistry), String> {
  let (mut manifests, mut manifests_by_name) = (Vec::with_capacity(wasm_manifests.len()), HashMap::with_capacity(wasm_manifests.len()));
  for raw in wasm_manifests {
    let manifest = load_wasm_manifest_file(&cordis_fs::resolve_relative_path(base_dir, raw))?;
    ensure(manifest.name.is_empty() || manifests_by_name.insert(manifest.name.clone(), manifests.len()).is_none(), || format!("duplicate --wasm-manifest name {:?}", manifest.name))?;
    manifests.push(manifest);
  }
  let trimmed_inject: Vec<&str> = wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
  let mut registry = WasmManifestRegistry::default();
  if wasm_plugins.is_empty() {
    for (i, m) in manifests.into_iter().enumerate() {
      let name = m.name.trim();
      ensure(!name.is_empty(), || format!("unnamed --wasm-manifest {:?} cannot match any cordis.yml plugin without a non-empty `name`", wasm_manifests.get(i).map_or("<unnamed>", String::as_str)))?;
      registry.by_stem.insert(name.to_owned(), m);
    }
    return Ok((Vec::new(), registry));
  }
  let (mut used, mut matched_indices) = (vec![false; manifests.len()], vec![None; wasm_plugins.len()]);
  for (idx, raw) in wasm_plugins.iter().enumerate() {
    if let Some(&m) = wasm_stem(raw).and_then(|st| manifests_by_name.get(st)).filter(|&&i| !used[i]) {
      (used[m], matched_indices[idx]) = (true, Some(m));
    }
  }
  if manifests.len() == wasm_plugins.len() {
    let mut rem = used.iter().enumerate().filter_map(|(i, &u)| (!u).then_some(i)).collect::<Vec<_>>().into_iter();
    matched_indices.iter_mut().filter(|s| s.is_none()).for_each(|slot| rem.next().into_iter().for_each(|m| (used[m], *slot) = (true, Some(m))));
  }
  if let Some(u) = used.iter().position(|&u| !u) {
    let label = if manifests[u].name.is_empty() { wasm_manifests.get(u).map_or("<unnamed>", String::as_str) } else { manifests[u].name.as_str() };
    return Err(format!("unmatched --wasm-manifest {label:?} does not match any --wasm plugin"));
  }
  let (canon_cfg_dir, mut inserts) = (std::fs::canonicalize(cfg_dir).ok(), Vec::with_capacity(wasm_plugins.len()));
  for (idx, raw) in wasm_plugins.iter().enumerate() {
    let p = Path::new(normalize_wasm_specifier(raw));
    let rel_if_abs = |cb: &Path| cordis_fs::canonicalize_under_canon_root(cb, p, true).ok().and_then(|cp| cp.strip_prefix(cb).ok().map(|r| r.to_string_lossy().replace('\\', "/")));
    let specifier = p.is_absolute().then(|| canon_cfg_dir.as_deref().and_then(rel_if_abs)).flatten().unwrap_or_else(|| raw.clone());
    let matched = matched_indices[idx].map(|m_idx| &manifests[m_idx]);
    let (plugin_id, is_synthetic) = matched.filter(|m| !m.name.is_empty()).map_or_else(|| (format!("cli-wasm-{idx}"), true), |m| (m.name.clone(), false));
    if is_synthetic {
      registry.synthetic_cli_ids.insert(plugin_id.clone());
    }
    let mut fields = vec![("id".into(), ConfigValue::String(plugin_id.clone())), ("name".into(), ConfigValue::String(specifier.clone()))];
    let push_inject = |fields: &mut Vec<(String, ConfigValue)>, mut base: Vec<String>| {
      let mut seen: HashSet<String> = base.iter().cloned().collect();
      base.extend(trimmed_inject.iter().filter(|&&svc| seen.insert(svc.to_owned())).map(|&svc| svc.to_owned()));
      (!base.is_empty()).then(|| fields.push(("inject".into(), ConfigValue::Array(base.into_iter().map(ConfigValue::String).collect()))));
    };
    let probe_spec = |cc: Option<&Path>| -> Result<DiskSidecarAndSig, String> {
      let (_, rel) = validate_confined_wasm_specifier_with_canon(cfg_dir, cc, &specifier)?;
      probe_confined_sidecars(&rel, Some(cfg_dir), cc)
    };
    if let Some(m) = matched {
      if !trimmed_inject.is_empty() && (m.signature.is_some() || canon_cfg_dir.as_deref().map_or(Ok::<_, String>(false), |cc| Ok(probe_spec(Some(cc))?.1.is_some()))?) {
        let mut base: Vec<String> = m.inject.iter().cloned().collect();
        _ = (base.sort(), push_inject(&mut fields, base));
      }
      registry.by_decl_id.insert(plugin_id, m.clone());
    } else {
      push_inject(&mut fields, Vec::new());
      if !wasm_preopened_dirs.is_empty() && matches!(probe_spec(canon_cfg_dir.as_deref())?, (None, None)) {
        let s = |v: &str| ConfigValue::String(v.into());
        let dirs = wasm_preopened_dirs
          .iter()
          .map(|d| {
            let mode = if matches!(d.mode, cordis_package_wasm::WasmWasiPreopenMode::ReadOnly) { "read_only" } else { "read_write" };
            ConfigValue::object(vec![("host_path".into(), s(&d.host_path)), ("guest_path".into(), s(&d.guest_path)), ("mode".into(), s(mode))])
          })
          .collect();
        let wasi = ConfigValue::object(vec![
          ("stdio_mode".into(), s("bounded_logger")),
          ("allow_stdout".into(), ConfigValue::Bool(true)),
          ("allow_stderr".into(), ConfigValue::Bool(true)),
          ("preopened_dirs".into(), ConfigValue::Array(dirs)),
        ]);
        fields.push(("wasi".into(), wasi));
      }
    }
    inserts.push(ConfigValue::object(fields));
  }
  Ok((inserts, registry))
}
pub(crate) async fn spawn_wasm_inner_fiber(
  inner_ctx: &cordis_core::Context, decl: &ConfigValue, name: &str, group_path: &[String], decl_inject: Inject, wasm: &WasmSpawnerState,
) -> Result<cordis_core::Fiber, CoreError> {
  use cordis_core::{EffectOutput, FiberOptions};
  use cordis_package_wasm::{CompileOptions, ComponentOptions, WasmPluginAbiVersion, WasmPluginConfig, WasmSource};
  let loader = wasm.ensure_loader_async().await?;
  let expected_rev = wasm.active_revision.load(Ordering::Acquire);
  let key = (group_path.to_vec(), decl.spec_id().map(str::to_owned), name.to_owned());
  let cached = lock(&wasm.prevalidated).remove(&key).and_then(|(rev, path, manifest)| (rev == expected_rev).then_some((path, manifest)));
  let (path, manifest) = match cached {
    Some(pre) => pre,
    None => {
      let (decl_b, name_b, base_dir_b, loader_b, registry_b, cli_inject_b, verified_manifests) =
        (decl.clone(), name.to_owned(), wasm.base_dir.clone(), loader.clone(), Arc::clone(&wasm.manifest_registry), Arc::clone(&wasm.cli_inject), wasm.verified_manifests());
      crate::blocking(
        move || {
          prepare_wasm_decl_with_verified(&decl_b, &name_b, (base_dir_b.as_deref(), None), Some(&loader_b), &registry_b, &verified_manifests, &cli_inject_b).map_err(|(c, m)| cerr(format!("{c}: {m}")))
        },
        |e| cerr(format!("WASM_PREPARE_JOIN_ERROR: {e}")),
      )
      .await?
    }
  };
  let pre_verified =
    Mutex::new((!manifest.name.trim().is_empty()).then(|| lock(&wasm.verified_boot).get(&path).and_then(|b| (!b.wasm_bytes.is_empty()).then(|| (b.wasm_bytes.clone(), b.envelope.clone())))).flatten());
  let manifest = Arc::new(manifest);
  let preloaded_manifest = wasm.manifest_registry.resolve(decl.spec_id(), name).cloned();
  let ignore_decl_id = decl.spec_id().is_some_and(|id| wasm.manifest_registry.is_synthetic_cli_id(id));
  let wrapper_inject = decl_inject.clone();
  let shared = Arc::new((path, manifest, loader, wasm.plugins.clone(), preloaded_manifest, decl_inject, wasm.base_dir.clone(), pre_verified, Arc::clone(&wasm.cli_inject), ignore_decl_id));
  let wrapper = CoreComponent::from_executor(Arc::new(move |ctx, raw_cfg| {
    let shared = Arc::clone(&shared);
    Box::pin(async move {
      let (path, manifest, loader, table, preloaded_manifest, decl_inject, base_dir, pre_verified, cli_inject, ignore_decl_id) = &*shared;
      let cur = raw_cfg.downcast::<ConfigValue>().map_err(|_| cerr("wasm config mismatch"))?;
      let false = matches!(cur.get("disabled"), Some(ConfigValue::Bool(true))) else { return Ok(EffectOutput::None) };
      let cur_routes = parse_decl_wasi_http_routes(&cur)?;
      let (source, envelope) = match lock(pre_verified).take() {
        Some((bytes, env)) => {
          if let Some(expected_md) = env.body.manifest_digest {
            ensure(expected_md == cordis_package_wasm::manifest_canonical_digest(manifest), || {
              cerr(format!(
                "INVALID_WASM_MANIFEST: resolved manifest for `{}` diverges from signed sidecar bound by detached signature {} (manifest_digest mismatch)",
                manifest.name,
                cordis_package_wasm::wasm_signature_sidecar_path(path).display()
              ))
            })?;
          }
          (WasmSource::bytes(manifest.name.clone(), bytes), manifest.signature.is_none().then_some(env))
        }
        None => (WasmSource::File(path.clone()), None),
      };
      let compiled = loader
        .compile(source, CompileOptions { envelope, manifest: Some((**manifest).clone()), ..Default::default() })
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
      let component = wrap_component_with_wasi_http_routes(raw_component.with_inject(child_inject), observer.clone(), &cur_routes)?;
      let child = ctx.use_component_with(component.clone(), Arc::new(wasm_cfg), FiberOptions::default())?;
      match child.settle().await {
        cordis_core::FiberSnapshot::Active | cordis_core::FiberSnapshot::Pending { .. } => {}
        cordis_core::FiberSnapshot::Failed { reason } => return Err(cerr(reason)),
        cordis_core::FiberSnapshot::Disposed => return Err(CoreError::Disposed),
        _ => return Err(CoreError::NotRunning),
      }
      let (fid, tbl) = (ctx.fiber().id(), table.clone());
      let reload_context = Some(WasmDeclReloadContext {
        decl: Arc::unwrap_or_clone(cur),
        preloaded_manifest: preloaded_manifest.clone(),
        decl_inject: decl_inject.clone(),
        base_dir: base_dir.clone(),
        http_routes: cur_routes,
        cli_inject: Arc::clone(cli_inject),
        ignore_decl_id: *ignore_decl_id,
      });
      table.record_for_fiber(fid, ActiveWasmPlugin { path: path.clone(), component, manifest: Arc::clone(manifest), observer, digest, signer_key_id, reload_context });
      Ok(EffectOutput::async_disposer(move || Box::pin(async move { (_ = (child.dispose().await, tbl.remove_by_fiber(fid)), Ok(())).1 })))
    })
  }))
  .with_name(format!("wasm:{name}"))
  .with_inject(wrapper_inject);
  inner_ctx.use_component_with(wrapper, Arc::new(decl.clone()), FiberOptions::default())
}

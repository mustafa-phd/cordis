#[cfg(feature = "template")]
use crate::env::validate_rel_path;
use crate::include::merge_component_inject;
use crate::{MAX_EVAL_DEPTH, MAX_MANIFEST_FILE_BYTES, ensure};
use cordis_core::lock::lock;
use cordis_core::{Component as CoreComponent, CoreError, Inject};
use cordis_fs::{ConfineError, FsIntercept, FsPermissionSet, PathInput, canonicalize_confined, has_traversal_or_abs, parent_dir_or_dot, resolve_path};
use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
use cordis_package_wasm::wasm_policy::strip_query_and_fragment;
use cordis_package_wasm::{
  WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmManifestLimits, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceProfile, WasmSignedEnvelope, WasmWasiPolicy,
  WireConfigValue, is_wasm_path, parse_blake3_hex,
};
use cordis_spec::value::ConfigValue;
use cordis_spec::{ObjectBuilder, SchemaType};
#[cfg(feature = "template")]
use cordis_template::TemplateInterceptMeta;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use url::Url;

pub_structs! {
  #[derive(Debug, Clone, PartialEq, Eq)] pub struct DeclarativeWasiHttpRoute { method: String, path: String, max_body_bytes: usize }
  #[derive(Clone)] pub struct WasmDeclReloadContext { decl: ConfigValue, preloaded_manifest: Option<WasmPluginManifest>, decl_inject: Inject, base_dir: Option<PathBuf>, http_routes: Vec<DeclarativeWasiHttpRoute>, cli_inject: Arc<[String]> }
  #[derive(Clone)] pub struct ActiveWasmPlugin { path: PathBuf, component: CoreComponent, manifest: Arc<WasmPluginManifest>, observer: WasmPluginObserver, digest: Blake3Hash, signer_key_id: Option<Blake3Hash>, reload_context: Option<WasmDeclReloadContext> }
}
priv_structs! {
  #[derive(Default)] struct TableInner { by_path: HashMap<PathBuf, (ActiveWasmPlugin, usize)>, by_fiber: HashMap<u64, PathBuf>, ledger: IntegrityLedger }
  #[derive(Clone, Default)] pub struct WasmPluginTable { inner: Arc<Mutex<TableInner>> }
  pub(crate) struct VerifiedWasmSidecar { pub decl_key: Option<String>, pub path: PathBuf, pub manifest: WasmPluginManifest, pub bytes: Vec<u8>, pub envelope: WasmSignedEnvelope }
  #[derive(Default, serde::Deserialize)] #[serde(default)]
  struct DeclManifestOverlay {
    inject: Option<InjectSpec>, #[serde(alias = "allowed_events", alias = "allowedEvents")] events: Option<StringOrVec>,
    #[serde(alias = "allowedOutboundHosts")] allowed_outbound_hosts: Option<StringOrVec>,
    #[serde(alias = "allowedEnv")] allowed_env: Option<StringOrVec>,
    #[serde(alias = "allowedKvStores")] allowed_kv_stores: Option<StringOrVec>,
    #[serde(alias = "allowedVariables")] allowed_variables: Option<StringOrVec>,
    #[serde(alias = "allowedProvides")] allowed_provides: Option<StringOrVec>,
    #[serde(alias = "maxProvidedServices")] max_provided_services: Option<usize>,
    #[serde(alias = "fsRoot")] fs_root: Option<String>, profile: Option<String>,
    signature: Option<WasmSignedEnvelope>, #[serde(alias = "expected_blake3")] blake3: Option<String>,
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
  #[derive(Deserialize)] struct FsRuleSpec { prefix: String, #[serde(default)] permissions: Option<FsPermsSpec> }
  #[derive(Default, Deserialize)] #[serde(default)]
  struct FsInterceptObjectSpec {
    #[serde(alias = "denyAll", alias = "deny")] deny_all: Option<bool>,
    #[serde(alias = "readOnly", alias = "read_only")] readonly: Option<bool>,
    permissions: Option<FsPermsSpec>, #[serde(alias = "baseUrl")] base_url: Option<String>,
    root: Option<String>, prefix: Option<String>, scheme: Option<String>, rules: Option<Vec<FsRuleSpec>>,
  }
  #[derive(Default)]
  struct PluginCeilingAcc { inject: HashSet<String>, events: HashSet<String>, outbound_hosts: HashSet<String>, env: HashSet<String>, kv_stores: HashSet<String>, variables: HashSet<String>, provides: HashSet<String> }
}
fn normalize_wasm_specifier(spec: &str) -> &str {
  strip_query_and_fragment(spec).trim()
}
pub fn load_confined_sidecar_manifest(wasm_path: &std::path::Path, base_dir: Option<&std::path::Path>) -> Result<Option<(std::path::PathBuf, cordis_package_wasm::WasmPluginManifest)>, String> {
  let (canon_base, rel_wasm) = resolve_confined_anchor_and_rel(wasm_path, base_dir)?;
  cordis_package_wasm::load_wasm_sidecar_manifest_confined(&rel_wasm, Some(&canon_base), MAX_MANIFEST_FILE_BYTES).map_err(|e| e.to_string())
}
#[derive(Clone)]
pub(crate) enum SidecarSignature {
  Unsigned,
  Embedded,
  Detached(PathBuf),
}
impl SidecarSignature {
  fn is_signed(&self) -> bool {
    !matches!(self, Self::Unsigned)
  }
  fn suffix(&self) -> String {
    match self {
      Self::Detached(p) => format!(" (detached signature {})", p.display()),
      Self::Unsigned | Self::Embedded => String::new(),
    }
  }
}
fn resolve_confined_anchor_and_rel(wasm_path: &Path, base_dir: Option<&Path>) -> Result<(PathBuf, PathBuf), String> {
  let (canon_base, raw_rel): (PathBuf, &Path) = match base_dir {
    Some(base) => {
      let canon = std::fs::canonicalize(base).map_err(|e| format!("failed to canonicalize wasm sidecar base directory {}: {e}", base.display()))?;
      let rel = if !wasm_path.is_absolute() {
        wasm_path
      } else if let Ok(r) = wasm_path.strip_prefix(&canon) {
        r
      } else if let Ok(r) = wasm_path.strip_prefix(base) {
        r
      } else {
        return Err(format!("wasm sidecar path {} escapes base directory {}", wasm_path.display(), canon.display()));
      };
      (canon, rel)
    }
    None => {
      let parent = parent_dir_or_dot(wasm_path);
      let canon = std::fs::canonicalize(parent).map_err(|e| format!("failed to canonicalize wasm sidecar directory {}: {e}", parent.display()))?;
      let fname = wasm_path.file_name().ok_or_else(|| format!("wasm path {} has no file name", wasm_path.display()))?;
      (canon, Path::new(fname))
    }
  };
  let rel_wasm = cordis_fs::normalize_confined_rel_path(raw_rel)
    .filter(|p| !p.as_os_str().is_empty())
    .ok_or_else(|| format!("wasm sidecar path {} escapes base directory {}", wasm_path.display(), canon_base.display()))?;
  Ok((canon_base, rel_wasm))
}
fn find_confined_detached_signature(wasm_path: &Path, base_dir: Option<&Path>) -> Result<Option<PathBuf>, String> {
  let (canon_base, rel_wasm) = resolve_confined_anchor_and_rel(wasm_path, base_dir)?;
  let anchor = cordis_fs::open_dir_nofollow(&canon_base).map_err(|e| format!("failed to open wasm sidecar base directory {}: {e}", canon_base.display()))?;
  let rel_sig = cordis_package_wasm::wasm_signature_sidecar_path(&rel_wasm);
  let display = canon_base.join(&rel_sig);
  match cordis_fs::open_file_nofollow_in_dir(&anchor, &rel_sig, cordis_fs::SafeOpenOptions::read_only()) {
    Ok(file) => {
      let meta = file.metadata().map_err(|e| format!("failed to inspect detached wasm signature {}: {e}", display.display()))?;
      ensure(meta.is_file(), || format!("detached wasm signature {} is not a regular file", display.display()))?;
      Ok(Some(display))
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
    Err(e) if cordis_fs::is_symlink_io_error(&e, &anchor, &rel_sig) => {
      Err(format!("symlink rejected for detached wasm signature {} within base directory {}: {e}", display.display(), canon_base.display()))
    }
    Err(e) => Err(format!("failed to open detached wasm signature {}: {e}", display.display())),
  }
}
pub(crate) fn detect_sidecar_signature(wasm_path: &Path, base_dir: Option<&Path>, sidecar: &WasmPluginManifest) -> Result<SidecarSignature, String> {
  if sidecar.signature.is_some() {
    return Ok(SidecarSignature::Embedded);
  }
  Ok(find_confined_detached_signature(wasm_path, base_dir)?.map_or(SidecarSignature::Unsigned, SidecarSignature::Detached))
}
#[cfg(feature = "hmr")]
pub(crate) struct ConfinedSidecarBundle {
  pub(crate) anchor: cordis_fs::CapDir,
  pub(crate) rel_wasm: PathBuf,
  pub(crate) sig: Option<(PathBuf, Vec<u8>)>,
  pub(crate) manifest: Option<(PathBuf, Vec<u8>)>,
}
#[cfg(feature = "hmr")]
pub(crate) fn read_confined_sidecar_bundle(wasm_path: &Path, base_dir: Option<&Path>, max_sig_bytes: usize, max_manifest_bytes: usize) -> Result<ConfinedSidecarBundle, String> {
  let (canon_base, rel_wasm) = resolve_confined_anchor_and_rel(wasm_path, base_dir)?;
  let anchor = cordis_fs::open_dir_nofollow(&canon_base).map_err(|e| format!("failed to open wasm sidecar base directory {}: {e}", canon_base.display()))?;
  let rel_sig = cordis_package_wasm::wasm_signature_sidecar_path(&rel_wasm);
  let sig_display = canon_base.join(&rel_sig);
  let sig = match cordis_package_wasm::read_regular_file_relative_bounded_io(&anchor, &rel_sig, &sig_display, max_sig_bytes) {
    Ok(bytes) => Some((sig_display, bytes)),
    Err(cordis_package_wasm::WasmHostError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => None,
    Err(cordis_package_wasm::WasmHostError::Io { source, .. }) if cordis_fs::is_symlink_io_error(&source, &anchor, &rel_sig) => {
      return Err(format!("symlink rejected for detached wasm signature {} within base directory {}: {source}", sig_display.display(), canon_base.display()));
    }
    Err(e) => return Err(format!("failed to read detached wasm signature {}: {e}", sig_display.display())),
  };
  let mut direct_os = rel_wasm.as_os_str().to_os_string();
  direct_os.push(".postcard");
  let direct = PathBuf::from(direct_os);
  let alt = rel_wasm.file_stem().and_then(|s| s.to_str()).map(|s| rel_wasm.with_file_name(format!("{s}.manifest.postcard")));
  let mut manifest = None;
  for rel_cand in std::iter::once(direct).chain(alt) {
    let display = canon_base.join(&rel_cand);
    match cordis_package_wasm::read_regular_file_relative_bounded_io(&anchor, &rel_cand, &display, max_manifest_bytes) {
      Ok(bytes) => {
        manifest = Some((display, bytes));
        break;
      }
      Err(cordis_package_wasm::WasmHostError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => continue,
      Err(cordis_package_wasm::WasmHostError::Io { source, .. }) if cordis_fs::is_symlink_io_error(&source, &anchor, &rel_cand) => {
        return Err(format!("symlink rejected for wasm sidecar manifest {} within base directory {}: {source}", display.display(), canon_base.display()));
      }
      Err(e) => return Err(format!("failed to read wasm sidecar manifest {}: {e}", display.display())),
    }
  }
  Ok(ConfinedSidecarBundle { anchor, rel_wasm, sig, manifest })
}
#[cfg(feature = "hmr")]
pub(crate) fn decode_sidecar_manifest_bytes(path: &Path, bytes: &[u8]) -> Result<WasmPluginManifest, String> {
  let m: WasmPluginManifest = cordis_package_wasm::decode_postcard(bytes).map_err(|e| format!("failed to decode postcard wasm sidecar manifest {}: {e}", path.display()))?;
  m.validate().map_err(|e| format!("invalid wasm sidecar manifest {}: {e}", path.display()))?;
  Ok(m)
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
  static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
    let u1 = || SchemaType::integer_range(Some(1), None);
    let u0 = || SchemaType::integer_range(Some(0), None);
    let s1 = || SchemaType::String { min_len: Some(1), max_len: None, one_of: None, format: None };
    let en = |vs: &[&str]| SchemaType::one_of(vs.iter().copied());
    let route_detailed = SchemaType::object()
      .field("template", s1(), true)
      .with_description("Relative template path to render")
      .field("stream", SchemaType::Boolean, false)
      .with_description("Enable streaming HTML responses")
      .build();
    let route_list_item = SchemaType::object()
      .field("path", s1(), true)
      .with_description("HTTP route path starting with `/`")
      .field("template", s1(), true)
      .with_description("Relative template path to render")
      .field("stream", SchemaType::Boolean, false)
      .with_description("Enable streaming HTML responses")
      .build();
    let routes_schema = SchemaType::Union {
      variants: vec![
        SchemaType::Map { values: Box::new(SchemaType::Union { variants: vec![s1(), route_detailed] }), min_properties: None, max_properties: None },
        SchemaType::array(route_list_item).build(),
      ],
    };
    let render_options_schema = SchemaType::object()
      .field("nonce_policy", en(&["per_request", "per-request", "perrequest", "disabled", "none"]), false)
      .with_description("CSP nonce policy for rendered responses")
      .field("error_mode", en(&["fallback", "strict"]), false)
      .with_description("Error handling mode for template rendering")
      .field("streaming_mode", en(&["out_of_order", "out-of-order", "outoforder", "in_order", "in-order", "inorder"]), false)
      .with_description("Streaming suspense flush order")
      .field("boundary_timeout_ms", u0(), false)
      .with_description("Suspense boundary timeout in milliseconds (0 disables)")
      .field("render_timeout_ms", u0(), false)
      .with_description("Overall render timeout in milliseconds (0 disables)")
      .field("max_output_bytes", u1(), false)
      .with_description("Maximum rendered HTML output size in bytes")
      .field("max_suspense_boundaries", u1(), false)
      .with_description("Maximum suspense boundaries per render")
      .field("emit_link_headers", SchemaType::Boolean, false)
      .with_description("Emit HTTP Link preload headers for rendered assets")
      .build();
    let cli_fields = SchemaType::object()
      .field("dir", s1(), false)
      .with_description("Relative directory under project root to preload and watch templates")
      .field("root", s1(), false)
      .with_description("Alias for `dir`")
      .field("routes", routes_schema, false)
      .with_description("Declarative HTTP routes mapped to templates (map or list form)")
      .field("render_options", render_options_schema, false)
      .with_description("SSR rendering options")
      .build();
    cordis_template::config_schema().clone().merge(cli_fields)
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
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum StringOrVec {
  One(String),
  Many(Vec<String>),
}
impl StringOrVec {
  fn into_set(self) -> HashSet<String> {
    let items = match self {
      Self::One(s) => vec![s],
      Self::Many(v) => v,
    };
    items.into_iter().filter_map(|s| (!s.trim().is_empty()).then(|| s.trim().to_owned())).collect()
  }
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
impl InjectSpec {
  fn into_set(self) -> HashSet<String> {
    let norm = |s: String| if s == "template" { "std:template".to_owned() } else { s };
    match self {
      Self::List(l) => l.into_set().into_iter().map(norm).collect(),
      Self::Map(m) => m
        .into_iter()
        .filter(|(_, v)| !matches!(v, InjectMapVal::Bool(false) | InjectMapVal::Null))
        .filter_map(|(k, _)| {
          let t = k.trim();
          (!t.is_empty()).then(|| norm(t.to_owned()))
        })
        .collect(),
    }
  }
}
pub fn parse_decl_wasm_manifest(decl: &ConfigValue) -> Result<WasmPluginManifest, CoreError> {
  resolve_decl_wasm_manifest_with_sidecar(decl, None, SidecarSignature::Unsigned)
}
pub fn config_value_to_wire(value: &ConfigValue) -> Result<WireConfigValue, CoreError> {
  convert_config_value(value, 0)
}
pub fn validate_decl_wasm_config(spec: &str, cfg: Option<&ConfigValue>, schema: &WasmConfigSchema) -> Result<(), CoreError> {
  schema.validate_config_value(spec, cfg).map_err(|e| merr(spec, e))
}
// ── Runtime WASM plugin table & spawner ─────────────────────────────────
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
  pub(crate) fn ledger_snapshot(&self) -> IntegrityLedger {
    lock(&self.inner).ledger.clone()
  }
  pub fn all(&self) -> Vec<ActiveWasmPlugin> {
    lock(&self.inner).by_path.values().map(|(p, _)| p.clone()).collect()
  }
  pub fn get(&self, path: &Path) -> Option<ActiveWasmPlugin> {
    if let Some((p, _)) = lock(&self.inner).by_path.get(path) {
      return Some(p.clone());
    }
    let canon = std::fs::canonicalize(path).ok()?;
    lock(&self.inner).by_path.get(&canon).map(|(p, _)| p.clone())
  }
  fn remove_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
    let mut st = lock(&self.inner);
    let p = st.by_fiber.remove(&fiber_id)?;
    st.evict(&p)
  }
  fn record_for_fiber(&self, fiber_id: u64, plugin: ActiveWasmPlugin) {
    let mut st = lock(&self.inner);
    let path = plugin.path.clone();
    let rec = (path.to_string_lossy().into_owned(), plugin.digest, plugin.signer_key_id);
    let _ = st.ledger.append_postcard("include.wasm.load", &rec);
    if let Some(prev) = st.by_fiber.insert(fiber_id, path.clone()) {
      if prev == path
        && let Some((slot, _)) = st.by_path.get_mut(&path)
      {
        *slot = plugin;
        return;
      }
      st.evict(&prev);
    }
    st.by_path
      .entry(path)
      .and_modify(|(slot, refs)| {
        *slot = plugin.clone();
        *refs += 1;
      })
      .or_insert((plugin, 1));
  }
}
type PrevalidatedWasmMap = Arc<Mutex<HashMap<(Vec<String>, Option<String>, String), (u64, PathBuf, WasmPluginManifest)>>>;
pub(crate) type VerifiedBootEntry = (WasmPluginManifest, Option<(Vec<u8>, WasmSignedEnvelope)>);
type VerifiedBootWasmMap = Arc<Mutex<HashMap<PathBuf, VerifiedBootEntry>>>;
impl WasmSpawnerState {
  pub fn new(loader: Option<WasmPluginLoader>, base_dir: Option<PathBuf>, preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>) -> Self {
    let cell = loader.map_or_else(tokio::sync::OnceCell::new, tokio::sync::OnceCell::from);
    Self {
      loader: Arc::new(cell),
      profile: WasmResourceProfile::Minimal,
      plugins: WasmPluginTable::default(),
      base_dir,
      preloaded_manifests,
      cli_inject: Arc::from([]),
      active_revision: Arc::new(AtomicU64::new(0)),
      prevalidated: Arc::new(Mutex::new(HashMap::new())),
      verified_boot: Arc::new(Mutex::new(HashMap::new())),
    }
  }
  pub(crate) fn with_cli_inject(mut self, cli_inject: Vec<String>) -> Self {
    self.cli_inject = Arc::from(cli_inject);
    self
  }
  pub(crate) fn with_verified_boot(self, verified: HashMap<PathBuf, VerifiedBootEntry>) -> Self {
    *lock(&self.verified_boot) = verified;
    self
  }
  pub async fn ensure_loader_async(&self) -> Result<WasmPluginLoader, CoreError> {
    let profile = self.profile;
    self
      .loader
      .get_or_try_init(|| async move {
        tokio::task::spawn_blocking(move || WasmPluginLoader::with_profile(profile))
          .await
          .map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))?
          .map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))
      })
      .await
      .cloned()
  }
  pub fn loader(&self) -> Result<WasmPluginLoader, CoreError> {
    if let Some(l) = self.loader.get() {
      return Ok(l.clone());
    }
    let l = WasmPluginLoader::with_profile(self.profile).map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))?;
    let _ = self.loader.set(l);
    self.loader.get().cloned().ok_or_else(|| cerr("WASM_LOADER_INIT_FAILED: loader cell empty"))
  }
}
#[doc(hidden)]
pub fn resolve_wasm_manifest_for_path(
  path: &Path, name: &str, decl: &ConfigValue, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded: Option<&WasmPluginManifest>, cli_inject: &[String],
) -> Result<WasmPluginManifest, (&'static str, String)> {
  resolve_wasm_manifest_with_sidecar_override(path, name, decl, &WasmManifestResolveCtx { base_dir, loader, preloaded, verified_sidecar: None, cli_inject })
}
#[derive(Deserialize)]
#[serde(untagged)]
enum FsPermsSpec {
  Null(()),
  One(String),
  Many(Vec<String>),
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
#[derive(Deserialize)]
#[serde(untagged)]
enum FsInterceptSpec {
  Null(()),
  Root(String),
  Obj(FsInterceptObjectSpec),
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
  let (mut icpt, has_base) = (FsIntercept::unrestricted(), base_url.is_some());
  if let Some(url) = base_url {
    icpt = icpt.with_base_url(url);
  }
  if let Some(s) = obj.root {
    let url = norm_fs_dir(&s)?;
    icpt = icpt.with_rule(url.as_str(), perms);
    if !has_base {
      icpt = icpt.with_base_url(url);
    }
  }
  if let Some(s) = obj.prefix {
    icpt = icpt.with_rule(norm_pfx(&s)?, perms);
  }
  if let Some(s) = obj.scheme.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
    icpt = icpt.with_scheme(s, perms);
  }
  let has_explicit_rules = obj.rules.is_some();
  for rule in obj.rules.unwrap_or_default() {
    icpt = icpt.with_rule(norm_pfx(&rule.prefix)?, rule.permissions.map_or(Ok(perms), FsPermsSpec::into_perms)?);
  }
  if icpt.is_unrestricted() {
    if has_explicit_rules || (has_explicit_perms && perms.is_empty()) {
      return Ok(deny_with_base(icpt.base_url().cloned()));
    }
    if has_explicit_perms {
      icpt = icpt.with_rule("", perms);
    }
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
  #[cfg(feature = "template")]
  fn tplerr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("invalid intercept.template: {m}"))
  }
  let raw = match spec {
    ConfigValue::String(ns) => ns.clone(),
    ConfigValue::Object(_) => {
      let o: TplObj = crate::config::deserialize_config_value(spec, false, false).map_err(tplerr)?;
      match (o.namespace, o.required) {
        (Some(ns), _) => ns,
        (None, Some(_)) => return Ok(TemplateInterceptMeta { namespace: None }),
        (None, None) => return Err(tplerr("namespace must be a non-empty string")),
      }
    }
    _ => return Err(tplerr(format!("expected string or object, got {}", spec.kind()))),
  };
  let ns = raw.trim();
  ensure(!(ns.is_empty()), || tplerr("namespace must not be empty"))?;
  validate_rel_path(ns, "namespace").map_err(tplerr)?;
  ensure(Path::new(ns).components().any(|c| matches!(c, Component::Normal(_))), || tplerr("invalid namespace path"))?;
  Ok(TemplateInterceptMeta { namespace: Some(ns.to_owned()) })
}
pub fn load_wasm_manifest_file(path: &Path) -> Result<WasmPluginManifest, String> {
  let b = cordis_fs::read_bounded_bytes(path, MAX_MANIFEST_FILE_BYTES).map_err(|e| format!("read manifest {}: {e}", path.display()))?;
  let is_json = path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("json"));
  let m: WasmPluginManifest = if is_json {
    #[cfg(feature = "json")]
    {
      serde_json::from_slice(&b).map_err(|e| format!("invalid JSON manifest {}: {e}", path.display()))?
    }
    #[cfg(not(feature = "json"))]
    {
      return Err(format!("JSON manifest {} requires the `json` feature", path.display()));
    }
  } else {
    cordis_package_wasm::decode_postcard(&b).map_err(|e| format!("invalid postcard manifest {}: {e}", path.display()))?
  };
  m.validate().map_err(|e| format!("invalid manifest {}: {e}", path.display()))?;
  Ok(m)
}
impl PluginCeilingAcc {
  fn merge_manifest(&mut self, m: &WasmPluginManifest) {
    self.inject.extend(m.inject.iter().cloned());
    self.events.extend(m.allowed_events.iter().cloned());
    self.outbound_hosts.extend(m.allowed_outbound_hosts.iter().cloned());
    self.env.extend(m.allowed_env.iter().cloned());
    self.kv_stores.extend(m.allowed_kv_stores.iter().cloned());
    self.variables.extend(m.allowed_variables.iter().cloned());
    self.provides.extend(m.allowed_provides.iter().cloned());
  }
  fn into_capability_set(mut self, env_allow: &HashSet<&str>) -> Result<cordis_package_wasm::WasmCapabilitySet, String> {
    self.env.retain(|k| env_allow.contains(k.as_str()));
    let mut caps = cordis_package_wasm::WasmCapabilitySet::deny_all()
      .with_allowed_inject(self.inject)
      .with_allowed_events(self.events)
      .with_allowed_env(self.env)
      .with_allowed_kv_stores(self.kv_stores)
      .with_allowed_variables(self.variables)
      .with_allowed_provides(self.provides);
    if !self.outbound_hosts.is_empty() {
      caps = caps.with_allowed_outbound_hosts(self.outbound_hosts).map_err(|e| e.to_string())?;
    }
    Ok(caps)
  }
}
pub fn resolve_worker_wasm_capabilities(
  wasm_inject: &[String], env_allow_list: &[String], effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>, verified_sidecars: &[(Option<String>, WasmPluginManifest)],
) -> Result<cordis_package_wasm::WasmCapabilityCeilingPolicy, String> {
  let cli_inject: Vec<String> = wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned).collect();
  let env_allow: HashSet<&str> = env_allow_list.iter().map(String::as_str).map(str::trim).filter(|s| !s.is_empty()).collect();
  let verified_keys: HashSet<&str> = verified_sidecars.iter().flat_map(|(dk, sc)| [Some(sc.name.trim()), dk.as_deref().map(str::trim)]).flatten().filter(|k| !k.is_empty()).collect();
  let mut per_plugin: HashMap<String, PluginCeilingAcc> = HashMap::new();
  let mut merge_for_key = |k: &str, m: &WasmPluginManifest, add_cli_inject: bool| {
    if !k.is_empty() {
      let entry = per_plugin.entry(k.to_owned()).or_default();
      entry.merge_manifest(m);
      if add_cli_inject && m.signature.is_none() {
        entry.inject.extend(cli_inject.iter().cloned());
      }
    }
  };
  for item in effective_tree {
    let _ = walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |decl, _es, disabled| -> Result<(), ()> {
      if !disabled && let Ok(m) = parse_decl_wasm_manifest(decl) {
        let key = m.name.trim();
        if !verified_keys.contains(key) {
          merge_for_key(key, &m, true);
          let spec = decl_name(decl);
          if is_wasm_path(spec)
            && let Some(stem) = Path::new(normalize_wasm_specifier(spec)).file_stem().and_then(|s| s.to_str()).map(str::trim).filter(|s| !s.is_empty() && *s != key)
            && !verified_keys.contains(stem)
          {
            merge_for_key(stem, &m, true);
          }
        }
      }
      Ok(())
    });
  }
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

fn obj_table(mut b: ObjectBuilder, fields: &[(&str, F)]) -> ObjectBuilder {
  for &(spec, ty) in fields {
    if spec.contains(':') {
      for entry in spec.split('\n').map(str::trim).filter(|s| !s.is_empty()) {
        let (k, desc) = entry.split_once(':').unwrap_or((entry, ""));
        let (k, req) = k.strip_suffix('!').map_or((k, false), |k| (k, true));
        b = b.field(k, ty.ty(), req);
        if !desc.is_empty() {
          b = b.with_description(desc);
        }
      }
    } else {
      for k in spec.split_whitespace() {
        b = b.field(k, ty.ty(), false);
      }
    }
  }
  b
}

fn builtin_schemas() -> &'static [SchemaType; 2] {
  static SCHEMAS: LazyLock<[SchemaType; 2]> = LazyLock::new(|| {
    let arr_of = |t: SchemaType| SchemaType::array(t).build();
    let plugin_spec = obj_table(
      SchemaType::object().lenient(),
      &[
        ("id:Unique plugin instance identifier\nname!:Built-in @cordisjs/* service name or .wasm plugin path\nfs_root:Confined filesystem root for WASM plugin", F::Str),
        ("disabled:Disable this plugin entry", F::Bool),
        ("config:Plugin or service configuration object\nlimits:WASM resource limit overrides\nwasi:WASI capability policy", F::AnyObj),
        ("inject:Host services injected into the plugin", F::Inject),
        ("profile", F::Enum(&["minimal", "standard", "polyglot"])),
      ],
    )
    .build();
    let plugin_build = obj_table(
      SchemaType::object().lenient(),
      &[
        ("source!:Plugin source directory\nsign_key:ML-DSA-65 signing secret key path\noutput!:Output .wasm artifact path\nartifact:Intermediate built .wasm artifact path", F::Str),
        ("id", F::Str),
        ("toolchain", F::Enum(&["auto", "rust"])),
        ("world", F::Enum(&["plugin", "wasi-http", "wasi-cloud"])),
        ("watch watch_ignore ignore_dirs watch_extensions build", F::StrOrArr),
      ],
    )
    .build();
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
    let env = obj_table(
      SchemaType::object().lenient(),
      &[
        ("mode:Environment mode name (e.g. development, production)\nenv_dir:Directory containing .env files", F::Str),
        ("env_file_path:Explicit .env file paths\nenv_prefix:Allowed environment variable prefixes", F::StrArr),
      ],
    )
    .build();
    [cordis_yml, env]
  });
  &SCHEMAS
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
      let f: FieldObj = crate::config::deserialize_config_value(v, false, false).map_err(|e| format!("config_schema field: {e}"))?;
      let _ = f.default;
      let mut s = if f.required { WasmConfigFieldSchema::required(parse_ty(&f.r#type)?) } else { WasmConfigFieldSchema::optional(parse_ty(&f.r#type)?) };
      (s.secret, s.default) = (f.secret, o.get("default").cloned());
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
      match entry {
        ConfigValue::Bool(b) if k == "strict" => schema.strict = *b,
        ConfigValue::Bool(_) => return Err(format!("config_schema field `{k}`: expected type string or field schema object")),
        other => _ = schema.fields.insert(k.clone(), parse_field_schema(other).map_err(|e| format!("config_schema field `{k}`: {e}"))?),
      }
    }
  }
  Ok(schema)
}

fn resolve_decl_wasm_manifest_with_sidecar(decl: &ConfigValue, sidecar: Option<(PathBuf, WasmPluginManifest)>, sig: SidecarSignature) -> Result<WasmPluginManifest, CoreError> {
  let spec = decl_name(decl);
  let logical = decl.spec_id().map(str::trim).filter(|s| !s.is_empty()).map(String::from).unwrap_or_else(|| {
    if is_wasm_path(spec) {
      Path::new(normalize_wasm_specifier(spec)).file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(String::from).unwrap_or_else(|| spec.to_owned())
    } else {
      spec.to_owned()
    }
  });
  let (mut m, signed, sc_path) = match sidecar {
    Some((p, m)) => {
      let s = m.signature.is_some() || sig.is_signed();
      (m, s, Some(p))
    }
    None => (WasmPluginManifest::new(logical.clone()), sig.is_signed(), None),
  };
  let overlay: DeclManifestOverlay =
    if matches!(decl, ConfigValue::Object(_)) { crate::config::deserialize_config_value(decl, false, false).map_err(|e| merr(spec, e.to_string()))? } else { DeclManifestOverlay::default() };
  let profile = overlay.profile.map(|s| WasmResourceProfile::parse(&s).ok_or_else(|| merr(spec, format!("unknown profile `{s}`")))).transpose()?;
  let limits: Option<WasmManifestLimits> =
    decl.get("limits").filter(|v| !matches!(v, ConfigValue::Null)).map(|v| crate::config::deserialize_config_value(v, true, true).map_err(|e| merr(spec, e.to_string()))).transpose()?;
  let wasi: Option<WasmWasiPolicy> =
    decl.get("wasi").filter(|v| !matches!(v, ConfigValue::Null)).map(|v| crate::config::deserialize_config_value(v, false, true).map_err(|e| merr(spec, e.to_string()))).transpose()?;
  let config_schema =
    decl.get("config_schema").or_else(|| decl.get("configSchema")).filter(|v| !matches!(v, ConfigValue::Null)).map(|v| parse_config_schema(v).map_err(|e| merr(spec, e))).transpose()?;
  let sig_suffix = sig.suffix();
  let deny = |k: &str| match &sc_path {
    Some(p) => merr(spec, format!("inline `{k}` cannot alter signed sidecar {}{sig_suffix}", p.display())),
    None => merr(spec, format!("inline `{k}` cannot alter signed plugin{sig_suffix}")),
  };
  let set = |k, v: Option<HashSet<String>>, dst: &mut HashSet<String>| -> Result<(), CoreError> {
    if let Some(v) = v {
      ensure(!(signed && v != *dst), || deny(k))?;
      if !signed {
        *dst = v;
      }
    }
    Ok(())
  };
  set("inject", overlay.inject.map(InjectSpec::into_set), &mut m.inject)?;
  if decl.get("intercept").and_then(ConfigValue::as_object).is_some_and(|o| o.iter().any(|(k, _)| k == "std:template" || k == "template")) {
    if signed {
      ensure(m.inject.contains("std:template"), || deny("intercept.template"))?;
    } else {
      m.inject.insert("std:template".to_owned());
    }
  }
  set("events", overlay.events.map(StringOrVec::into_set), &mut m.allowed_events)?;
  set("allowed_outbound_hosts", overlay.allowed_outbound_hosts.map(StringOrVec::into_set), &mut m.allowed_outbound_hosts)?;
  set("allowed_env", overlay.allowed_env.map(StringOrVec::into_set), &mut m.allowed_env)?;
  set("allowed_kv_stores", overlay.allowed_kv_stores.map(StringOrVec::into_set), &mut m.allowed_kv_stores)?;
  set("allowed_variables", overlay.allowed_variables.map(StringOrVec::into_set), &mut m.allowed_variables)?;
  set("allowed_provides", overlay.allowed_provides.map(StringOrVec::into_set), &mut m.allowed_provides)?;
  macro_rules! opt {
    ($k:expr, $val:expr => $dst:expr; $fill:expr) => {
      if let Some(v) = $val {
        ensure(!(signed && $dst.as_ref() != Some(&v) && !($fill && $dst.is_none())), || deny($k))?;
        $dst = Some(v);
      }
    };
  }
  opt!("fs_root", overlay.fs_root => m.fs_root; false);
  opt!("profile", profile => m.profile; false);
  opt!("limits", limits => m.limits; false);
  if let Some(v) = overlay.max_provided_services {
    let existing = m.limits.as_ref().and_then(|l| l.max_provided_services);
    ensure(!(signed && existing != Some(v)), || deny("max_provided_services"))?;
    m.limits.get_or_insert_with(Default::default).max_provided_services = Some(v);
  }
  opt!("wasi", wasi => m.wasi; false);
  opt!("config_schema", config_schema => m.config_schema; false);
  opt!("signature", overlay.signature => m.signature; false);
  if let Some(raw) = overlay.blake3 {
    parse_blake3_hex(&raw).map_err(|e| merr(spec, e))?;
    opt!("blake3", Some(raw.trim().to_ascii_lowercase()) => m.expected_blake3; true);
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

fn ensure_confined(path: &Path, base: &Path, label: &str) -> Result<PathBuf, String> {
  canonicalize_confined(base, path, false).map_err(|e| match e {
    ConfineError::BaseIo(io) => format!("canonicalize {}: {io}", base.display()),
    ConfineError::TargetIo(io) => format!("canonicalize `{label}`: {io}"),
    ConfineError::Escapes => format!("`{label}` escapes {}", base.display()),
  })
}

fn resolve_confined_wasm_path(spec: &str, base_dir: Option<&Path>) -> Result<PathBuf, String> {
  let clean = normalize_wasm_specifier(spec);
  let Some(base) = base_dir else {
    return if clean.starts_with("file://") {
      Url::parse(clean).map_err(|e| format!("INVALID_WASM_URL: `{spec}`: {e}"))?.to_file_path().map_err(|()| format!("INVALID_WASM_URL: `{spec}`"))
    } else {
      Ok(PathBuf::from(clean))
    };
  };
  let is_file = clean.len() >= 5 && clean[..5].eq_ignore_ascii_case("file:");
  let p = Path::new(clean);
  ensure(!(clean.is_empty() || clean.contains('\0') || is_file || p.is_absolute()), || format!("wasm `{spec}` must be relative to {}", base.display()))?;
  ensure(!(has_traversal_or_abs(p)), || format!("wasm `{spec}` escapes {}", base.display()))?;
  ensure(p.components().any(|c| matches!(c, Component::Normal(_))), || format!("wasm `{spec}` has no file component"))?;
  ensure_confined(&base.join(clean), base, spec)
}

struct WasmManifestResolveCtx<'a> {
  base_dir: Option<&'a Path>,
  loader: Option<&'a WasmPluginLoader>,
  preloaded: Option<&'a WasmPluginManifest>,
  verified_sidecar: Option<&'a WasmPluginManifest>,
  cli_inject: &'a [String],
}

fn resolve_wasm_manifest_with_sidecar_override(path: &Path, name: &str, decl: &ConfigValue, ctx: &WasmManifestResolveCtx<'_>) -> Result<WasmPluginManifest, (&'static str, String)> {
  let WasmManifestResolveCtx { base_dir, loader, preloaded, verified_sidecar, cli_inject } = *ctx;
  let disk_sidecar =
    if let Some(vs) = verified_sidecar { Some((path.to_path_buf(), vs.clone())) } else { load_confined_sidecar_manifest(path, base_dir).map_err(|e| herr("INVALID_WASM_MANIFEST", e))? };
  let (effective_sidecar, sig) = match (disk_sidecar, preloaded) {
    (Some((sp, sc)), preloaded_opt) => {
      let mut sig = detect_sidecar_signature(path, base_dir, &sc).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
      if verified_sidecar.is_some() && !sig.is_signed() {
        sig = SidecarSignature::Detached(cordis_package_wasm::wasm_signature_sidecar_path(path));
      }
      match preloaded_opt {
        Some(pm) if sig.is_signed() => {
          ensure(*pm == sc, || herr("INVALID_WASM_MANIFEST", format!("manifest for `{name}` cannot alter signed sidecar {}{}", sp.display(), sig.suffix())))?;
          (Some((sp, sc)), sig)
        }
        Some(pm) => {
          let pm_sig = detect_sidecar_signature(path, base_dir, pm).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
          (Some((PathBuf::from("<cli-manifest>"), pm.clone())), pm_sig)
        }
        None => (Some((sp, sc)), sig),
      }
    }
    (None, Some(pm)) => {
      let pm_sig = detect_sidecar_signature(path, base_dir, pm).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
      (Some((PathBuf::from("<cli-manifest>"), pm.clone())), pm_sig)
    }
    (None, None) => {
      let sig = find_confined_detached_signature(path, base_dir).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?.map_or(SidecarSignature::Unsigned, SidecarSignature::Detached);
      (None, sig)
    }
  };
  let mut manifest = resolve_decl_wasm_manifest_with_sidecar(decl, effective_sidecar, sig.clone()).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
  if !sig.is_signed() && manifest.signature.is_none() && !cli_inject.is_empty() {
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

#[cfg(feature = "hmr")]
pub(crate) fn resolve_wasm_manifest_from_preread(
  name: &str, decl: &ConfigValue, loader: &WasmPluginLoader, preloaded: Option<&WasmPluginManifest>, disk_sidecar: Option<(PathBuf, WasmPluginManifest)>, detached_sig: Option<&Path>,
  cli_inject: &[String],
) -> Result<WasmPluginManifest, (&'static str, String)> {
  let sig_for = |m: &WasmPluginManifest| {
    if m.signature.is_some() { SidecarSignature::Embedded } else { detached_sig.map_or(SidecarSignature::Unsigned, |p| SidecarSignature::Detached(p.to_path_buf())) }
  };
  let (effective_sidecar, sig) = match (disk_sidecar, preloaded) {
    (Some((sp, sc)), preloaded_opt) => {
      let sig = sig_for(&sc);
      match preloaded_opt {
        Some(pm) if sig.is_signed() => {
          ensure(*pm == sc, || herr("INVALID_WASM_MANIFEST", format!("manifest for `{name}` cannot alter signed sidecar {}{}", sp.display(), sig.suffix())))?;
          (Some((sp, sc)), sig)
        }
        Some(pm) => (Some((PathBuf::from("<cli-manifest>"), pm.clone())), sig_for(pm)),
        None => (Some((sp, sc)), sig),
      }
    }
    (None, Some(pm)) => (Some((PathBuf::from("<cli-manifest>"), pm.clone())), sig_for(pm)),
    (None, None) => (None, detached_sig.map_or(SidecarSignature::Unsigned, |p| SidecarSignature::Detached(p.to_path_buf()))),
  };
  let mut manifest = resolve_decl_wasm_manifest_with_sidecar(decl, effective_sidecar, sig.clone()).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
  if !sig.is_signed() && manifest.signature.is_none() && !cli_inject.is_empty() {
    manifest.inject.extend(cli_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned));
    manifest.validate().map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
  }
  if let Some(ref s) = manifest.config_schema {
    validate_decl_wasm_config(name, decl.get("config"), s).map_err(|e| herr("INVALID_WASM_CONFIG", e))?;
  }
  validate_manifest_policy(loader, &manifest).map_err(|e| herr("WASM_POLICY_DENIED", e))?;
  Ok(manifest)
}

pub(crate) fn validate_manifest_policy(loader: &WasmPluginLoader, manifest: &WasmPluginManifest) -> Result<cordis_package_wasm::WasmResourceLimits, cordis_package_wasm::WasmHostError> {
  let limits = loader.resolve_manifest_limits(manifest)?;
  loader.resolve_manifest_wasi_policy(manifest)?;
  loader.resolve_manifest_fs_root(manifest)?;
  Ok(limits)
}

pub(crate) fn prepare_wasm_decl_with_verified(
  decl: &ConfigValue, name: &str, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded_manifests: &HashMap<String, WasmPluginManifest>,
  verified_manifests: &HashMap<PathBuf, WasmPluginManifest>, cli_inject: &[String],
) -> Result<(PathBuf, WasmPluginManifest), (&'static str, String)> {
  parse_decl_wasi_http_routes(decl).map_err(|e| herr("WASI_HTTP_ROUTE_INVALID", e))?;
  if let Some(cfg) = decl.get("config") {
    config_value_to_wire(cfg).map_err(|e| herr("WASM_CONFIG_ENCODE_FAILED", e))?;
  }
  let path = resolve_confined_wasm_path(name, base_dir).map_err(|e| herr("WASM_PATH_OUTSIDE_BASE_DIR", e))?;
  let preloaded = decl.spec_id().and_then(|id| preloaded_manifests.get(id));
  let verified = verified_manifests.get(&path);
  let manifest = resolve_wasm_manifest_with_sidecar_override(&path, name, decl, &WasmManifestResolveCtx { base_dir, loader, preloaded, verified_sidecar: verified, cli_inject })?;
  Ok((path, manifest))
}

fn fserr(m: impl std::fmt::Display) -> CoreError {
  CoreError::custom(format!("invalid intercept.fs: {m}"))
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

fn deny_with_base(base: Option<Url>) -> FsIntercept {
  let mut d = FsIntercept::deny_all();
  if let Some(u) = base {
    d = d.with_base_url(u);
  }
  d
}

fn canonical_http_method(raw: &str) -> Option<&'static str> {
  const METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "ALL"];
  if raw == "*" { Some("ALL") } else { METHODS.iter().copied().find(|m| raw.eq_ignore_ascii_case(m)) }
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

fn profile_rank(p: cordis_package_wasm::WasmResourceProfile) -> u8 {
  match p {
    cordis_package_wasm::WasmResourceProfile::Minimal => 0,
    cordis_package_wasm::WasmResourceProfile::Standard => 1,
    cordis_package_wasm::WasmResourceProfile::Polyglot => 2,
  }
}

type VerifiedSidecar = (PathBuf, WasmPluginManifest, Vec<u8>, WasmSignedEnvelope);

fn load_verified_sidecar(
  cfg_dir: &Path, raw: &str, explicit_id: Option<&str>, preloaded: Option<&WasmPluginManifest>, trust_store: &cordis_package_wasm::TrustStore, max_wasm_bytes: usize,
) -> Result<Option<VerifiedSidecar>, String> {
  let clean = normalize_wasm_specifier(raw);
  let wp = cordis_fs::resolve_relative_path(cfg_dir, clean);
  let (canon_dir, rel_wasm) = resolve_confined_anchor_and_rel(&wp, Some(cfg_dir))?;
  let anchor = cordis_fs::open_dir_nofollow(&canon_dir).map_err(|e| format!("failed to open wasm base directory {}: {e}", canon_dir.display()))?;
  let baseline =
    cordis_package_wasm::load_wasm_sidecar_manifest_confined(&rel_wasm, Some(&canon_dir), MAX_MANIFEST_FILE_BYTES).map_err(|e| e.to_string())?.map(|(_, m)| m).or_else(|| preloaded.cloned());
  let rel_sig = cordis_package_wasm::wasm_signature_sidecar_path(&rel_wasm);
  let sig_display = canon_dir.join(&rel_sig);
  let detached_env = match cordis_package_wasm::read_regular_file_relative_bounded_io(&anchor, &rel_sig, &sig_display, crate::MAX_SIGNATURE_FILE_BYTES) {
    Ok(sig_bytes) => Some(cordis_package_wasm::decode_wasm_envelope(&sig_bytes).map_err(|e| format!("failed to decode wasm signature {}: {e}", sig_display.display()))?),
    Err(cordis_package_wasm::WasmHostError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => None,
    Err(e) => return Err(format!("failed to read wasm signature {}: {e}", sig_display.display())),
  };
  let Some(envelope) = detached_env.or_else(|| baseline.as_ref().and_then(|m| m.signature.clone())) else {
    return Ok(None);
  };
  let sidecar = baseline.unwrap_or_else(|| WasmPluginManifest { name: explicit_id.unwrap_or_default().to_owned(), ..WasmPluginManifest::default() });
  ensure(!(envelope.body.manifest_digest.is_none() && sidecar.has_policy_overrides()), || {
    format!("signed wasm plugin {} has sidecar manifest policy overrides not bound by manifest_digest", wp.display())
  })?;
  let wasm_bytes = cordis_package_wasm::read_regular_file_relative_bounded_io(&anchor, &rel_wasm, &wp, max_wasm_bytes).map_err(|e| format!("failed to read wasm plugin {}: {e}", wp.display()))?;
  let expected_name = crate::signing::resolve_wasm_plugin_name_with_manifest(&wp, None, Some(&sidecar), explicit_id);
  let check_manifest = envelope.body.manifest_digest.is_some().then_some(&sidecar);
  crate::signing::verify_wasm_embedded_signature(trust_store, &wasm_bytes, &envelope, expected_name.as_deref(), check_manifest)
    .map_err(|e| format!("wasm signature verification failed for {}: {}", wp.display(), e.message()))?;
  let canon_wasm = std::fs::canonicalize(canon_dir.join(&rel_wasm)).unwrap_or_else(|_| canon_dir.join(&rel_wasm));
  Ok(Some((canon_wasm, sidecar, wasm_bytes, envelope)))
}

pub(crate) fn collect_verified_sidecars(
  wasm_plugins: &[String], wasm_manifests: &HashMap<String, WasmPluginManifest>, cfg_dir: &Path, effective_tree: &[ConfigValue], trust_store: Option<&cordis_package_wasm::TrustStore>,
  max_wasm_bytes: usize,
) -> Result<Vec<VerifiedWasmSidecar>, String> {
  let Some(store) = trust_store else { return Ok(Vec::new()) };
  let stem_of = |s: &str| Path::new(normalize_wasm_specifier(s)).file_stem().and_then(|x| x.to_str()).filter(|x| !x.trim().is_empty()).map(str::to_owned);
  let mut verified = Vec::new();
  for (idx, raw) in wasm_plugins.iter().enumerate() {
    let stem = stem_of(raw);
    let cli_id = format!("cli-wasm-{idx}");
    let preloaded = stem.as_deref().and_then(|s| wasm_manifests.get(s)).or_else(|| wasm_manifests.get(&cli_id));
    let explicit_id = preloaded.map(|m| m.name.as_str()).filter(|s| !s.trim().is_empty());
    if let Some((path, manifest, bytes, envelope)) = load_verified_sidecar(cfg_dir, raw, explicit_id, preloaded, store, max_wasm_bytes)? {
      verified.push(VerifiedWasmSidecar { decl_key: stem.or(Some(cli_id)), path, manifest, bytes, envelope });
    }
  }
  for item in effective_tree {
    walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |decl, es, disabled| -> Result<(), String> {
      if !disabled && let Some(name) = es.get("name").and_then(ConfigValue::as_str).filter(|n| cordis_package_wasm::is_wasm_path(n)) {
        let spec_id = decl.spec_id().map(str::trim).filter(|s| !s.is_empty());
        let stem = stem_of(name);
        let preloaded = spec_id.and_then(|id| wasm_manifests.get(id)).or_else(|| stem.as_deref().and_then(|s| wasm_manifests.get(s)));
        if let Some((path, manifest, bytes, envelope)) = load_verified_sidecar(cfg_dir, name, spec_id, preloaded, store, max_wasm_bytes)? {
          let decl_key = spec_id.map(str::to_owned).or(stem);
          verified.push(VerifiedWasmSidecar { decl_key, path, manifest, bytes, envelope });
        }
      }
      Ok(())
    })?;
  }
  Ok(verified)
}

pub(crate) fn resolve_worker_wasm_profile(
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
  for item in effective_tree {
    let _ = walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |_, es, disabled| -> Result<(), ()> {
      if !disabled && let Some(p) = es.get("profile").and_then(ConfigValue::as_str).and_then(cordis_package_wasm::WasmResourceProfile::parse) {
        bump(p);
      }
      Ok(())
    });
  }
  highest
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
        let clean_spec = normalize_wasm_specifier(&specifier);
        let is_signed = if m.signature.is_some() {
          true
        } else if canon_cfg_dir.is_some() {
          let wasm_path = cordis_fs::resolve_relative_path(cfg_dir, clean_spec);
          let sig_base = (!Path::new(clean_spec).is_absolute()).then_some(cfg_dir);
          find_confined_detached_signature(&wasm_path, sig_base)?.is_some()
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
        let clean_spec = normalize_wasm_specifier(&specifier);
        let wasm_path = cordis_fs::resolve_relative_path(cfg_dir, clean_spec);
        let sig_base = (!Path::new(clean_spec).is_absolute()).then_some(cfg_dir);
        let has_sidecar = load_confined_sidecar_manifest(&wasm_path, sig_base)?.is_some();
        let has_sig = find_confined_detached_signature(&wasm_path, sig_base)?.is_some();
        if !has_sidecar && !has_sig {
          let dirs = wasm_preopened_dirs
            .iter()
            .map(|d| {
              let mode = match d.mode {
                cordis_package_wasm::WasmWasiPreopenMode::ReadOnly => "read_only",
                cordis_package_wasm::WasmWasiPreopenMode::ReadWrite => "read_write",
              };
              ConfigValue::object(vec![
                ("host_path".into(), ConfigValue::String(d.host_path.clone())),
                ("guest_path".into(), ConfigValue::String(d.guest_path.clone())),
                ("mode".into(), ConfigValue::String(mode.into())),
              ])
            })
            .collect();
          fields.push((
            "wasi".into(),
            ConfigValue::object(vec![
              ("stdio_mode".into(), ConfigValue::String("bounded_logger".into())),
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
      let verified_manifests: HashMap<PathBuf, WasmPluginManifest> = lock(&wasm.verified_boot).iter().map(|(p, (m, _))| (p.clone(), m.clone())).collect();
      tokio::task::spawn_blocking(move || {
        prepare_wasm_decl_with_verified(&decl_b, &name_b, base_dir_b.as_deref(), Some(&loader_b), &preloaded_b, &verified_manifests, &cli_inject_b).map_err(|(c, m)| cerr(format!("{c}: {m}")))
      })
      .await
      .map_err(|e| cerr(format!("WASM_PREPARE_JOIN_ERROR: {e}")))??
    }
  };
  let pre_verified =
    Mutex::new((!manifest.name.trim().is_empty()).then(|| lock(&wasm.verified_boot).get_mut(&path).and_then(|(sc, b)| b.take().map(|(bytes, env)| (sc.clone(), bytes, env)))).flatten());
  let manifest = Arc::new(manifest);
  let preloaded_manifest = decl.spec_id().and_then(|id| wasm.preloaded_manifests.get(id)).cloned();
  let inject = merge_component_inject(&loader.resolve_manifest_inject(&manifest), decl_inject.clone());
  let shared = Arc::new((path, manifest, loader, wasm.plugins.clone(), inject.clone(), preloaded_manifest, decl_inject, wasm.base_dir.clone(), pre_verified, Arc::clone(&wasm.cli_inject)));
  let wrapper = CoreComponent::from_executor(Arc::new(move |ctx, raw_cfg| {
    let shared = Arc::clone(&shared);
    Box::pin(async move {
      let (path, manifest, loader, table, child_inject, preloaded_manifest, decl_inject, base_dir, pre_verified, cli_inject) = &*shared;
      let cur = raw_cfg.downcast::<ConfigValue>().map_err(|_| cerr("wasm config mismatch"))?;
      if matches!(cur.get("disabled"), Some(ConfigValue::Bool(true))) {
        return Ok(EffectOutput::None);
      }
      let cur_routes = parse_decl_wasi_http_routes(&cur)?;
      let (source, envelope, compile_manifest) = match lock(pre_verified).take() {
        Some((_verified_sidecar, bytes, env)) => {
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
        .map_err(|e| cerr(format!("WASM_POLICY_DENIED: {e}")))?
        .with_inject(child_inject.clone());
      let component = wrap_component_with_wasi_http_routes(raw_component, observer.clone(), &cur_routes)?;
      let child = ctx.use_component_with(component.clone(), Arc::new(wasm_cfg), FiberOptions::default())?;
      match child.settle().await {
        cordis_core::FiberSnapshot::Active | cordis_core::FiberSnapshot::Pending { .. } => {}
        cordis_core::FiberSnapshot::Failed { reason } => return Err(cerr(reason)),
        cordis_core::FiberSnapshot::Disposed => return Err(CoreError::Disposed),
        _ => return Err(CoreError::NotRunning),
      }
      let fid = ctx.fiber().id();
      let reload_context = Some(WasmDeclReloadContext {
        decl: (*cur).clone(),
        preloaded_manifest: preloaded_manifest.clone(),
        decl_inject: decl_inject.clone(),
        base_dir: base_dir.clone(),
        http_routes: cur_routes,
        cli_inject: Arc::clone(cli_inject),
      });
      table.record_for_fiber(fid, ActiveWasmPlugin { path: path.clone(), component, manifest: Arc::clone(manifest), observer, digest, signer_key_id, reload_context });
      let tbl = table.clone();
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          let _ = child.dispose().await;
          let _ = tbl.remove_by_fiber(fid);
          Ok(())
        })
      }))
    })
  }))
  .with_name(format!("wasm:{name}"))
  .with_inject(inject);
  inner_ctx.use_component_with(wrapper, Arc::new(decl.clone()), FiberOptions::default())
}

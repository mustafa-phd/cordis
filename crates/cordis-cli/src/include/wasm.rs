use std::sync::OnceLock;

use cordis_spec::{ObjectBuilder, SchemaType};

fn add_opt(mut b: ObjectBuilder, keys: &str, ty: impl Fn() -> SchemaType) -> ObjectBuilder {
  for k in keys.split_whitespace() {
    b = b.field(k, SchemaType::Optional { inner: Box::new(ty()) }, false);
  }
  b
}

/// Static, target-independent [`SchemaType`] for declarative `.wasm` manifest fields.
pub fn decl_wasm_manifest_schema() -> &'static SchemaType {
  static SCHEMA: OnceLock<SchemaType> = OnceLock::new();
  SCHEMA.get_or_init(|| {
    let s = || SchemaType::String { min_len: None, max_len: None, one_of: None };
    let u = || SchemaType::Number { min: Some(0.0), max: None, integer: true };
    let opt = |t| SchemaType::Optional { inner: Box::new(t) };
    let arr = || SchemaType::Array { items: Box::new(s()), max_items: None };
    let u8t = SchemaType::Number { min: Some(0.0), max: Some(255.0), integer: true };
    let limits = add_opt(
      SchemaType::object().field("max_event_hops", opt(u8t), false),
      "max_memory_bytes max_payload_bytes max_stdio_line_bytes max_stdio_buffer_bytes max_subscriptions max_routes_per_plugin max_head_hooks_per_plugin max_active_timers min_timer_interval_ms event_queue_capacity max_concurrent_instances max_table_elements max_instances max_tables max_memories init_fuel initial_fuel dispose_fuel epoch_deadline",
      u,
    )
    .build();
    let stdio = SchemaType::String { min_len: None, max_len: None, one_of: Some(vec!["drop".into(), "bounded_logger".into()]) };
    let wasi = add_opt(
      add_opt(
        SchemaType::object().field("stdio_mode", opt(stdio), false).field("env", opt(SchemaType::Map { values: Box::new(s()) }), false).field("args", opt(arr()), false),
        "allow_stdout allow_stderr allow_wall_clock allow_monotonic_clock",
        || SchemaType::Boolean,
      ),
      "max_stdio_line_bytes max_stdio_buffer_bytes",
      u,
    )
    .build();
    let sig = add_opt(SchemaType::object().field("algorithm", s(), true).field("signature", s(), true), "public_key publicKey", s).build();
    let b = SchemaType::object()
      .field("inject", opt(SchemaType::Union { variants: vec![s(), arr(), SchemaType::object().lenient().build()] }), false)
      .field("limits", opt(limits), false)
      .field("wasi", opt(wasi), false)
      .field("signature", opt(sig), false);
    let b = add_opt(
      b,
      "events allowed_events allowed_outbound_hosts allowedOutboundHosts allowed_env allowedEnv allowed_kv_stores allowedKvStores allowed_variables allowedVariables",
      || SchemaType::Union { variants: vec![s(), arr()] },
    );
    let b = add_opt(b, "fs_root fsRoot profile blake3 expected_blake3 sha256 expected_sha256", s);
    add_opt(b, "config_schema configSchema", || SchemaType::object().lenient().build()).build()
  })
}

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
mod native {
  use std::collections::{HashMap, HashSet};
  use std::path::{Component as PathComponent, Path, PathBuf};
  use std::sync::{Arc, Mutex};

  use cordis_core::lock::lock;
  use cordis_core::{Component, Context, CoreError, EffectOutput, Fiber, FiberOptions, Inject};
  use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
  use cordis_package_wasm::{
    WasmConfigEntry, WasmConfigField, WasmConfigSchema, WasmConfigValue, WasmManifestLimits, WasmManifestSignature, WasmPluginAbiVersion, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest,
    WasmPluginObserver, WasmResourceProfile, WasmWasiPolicy, find_wasm_sidecar_manifest, load_wasm_sidecar_manifest, parse_blake3_hex, parse_sha256_hex,
  };
  use cordis_spec::{ConfigValue, GROUP_NAME};
  use serde::Deserialize;
  use url::Url;

  use crate::env::{ConfineError, canonicalize_confined, has_traversal_or_abs};
  use crate::include::parse::unwrap_raw;
  use crate::include::{ComponentMap, GroupAction, HostError, decl_name, extract_group_items_slice, is_decl_disabled, is_wasm_specifier, merge_component_inject, strip_query_and_fragment};

  fn cerr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(m.to_string())
  }
  fn herr(c: &str, m: impl std::fmt::Display) -> HostError {
    HostError::new(c, m.to_string())
  }
  fn merr(s: &str, m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("invalid wasm manifest for `{s}`: {m}"))
  }

  // ── Declarative manifest parsing & config lowering ──────────────────────

  #[derive(Deserialize)]
  #[serde(untagged)]
  enum StringSetInput {
    Single(String),
    List(Vec<String>),
  }

  impl StringSetInput {
    fn into_set(self) -> HashSet<String> {
      let mut set = HashSet::new();
      let mut add = |s: &str| {
        let t = s.trim();
        if !t.is_empty() {
          set.insert(t.to_owned());
        }
      };
      match self {
        Self::Single(s) => add(&s),
        Self::List(items) => {
          for s in items {
            add(&s);
          }
        }
      }
      set
    }
  }

  #[derive(Deserialize)]
  #[serde(untagged)]
  enum InjectInput {
    Single(String),
    List(Vec<String>),
    Map(HashMap<String, serde_json::Value>),
  }

  impl InjectInput {
    fn into_set(self) -> HashSet<String> {
      let mut set = HashSet::new();
      let mut add = |s: &str| {
        let t = s.trim();
        if !t.is_empty() {
          set.insert(t.to_owned());
        }
      };
      match self {
        Self::Single(s) => add(&s),
        Self::List(items) => {
          for s in items {
            add(&s);
          }
        }
        Self::Map(entries) => {
          for (k, v) in entries {
            if !matches!(v, serde_json::Value::Bool(false) | serde_json::Value::Null) {
              add(&k);
            }
          }
        }
      }
      set
    }
  }

  #[derive(Default, Deserialize)]
  #[serde(default)]
  struct DeclManifestOverlay {
    inject: Option<InjectInput>,
    #[serde(alias = "allowed_events")]
    events: Option<StringSetInput>,
    #[serde(alias = "allowedOutboundHosts")]
    allowed_outbound_hosts: Option<StringSetInput>,
    #[serde(alias = "allowedEnv")]
    allowed_env: Option<StringSetInput>,
    #[serde(alias = "allowedKvStores")]
    allowed_kv_stores: Option<StringSetInput>,
    #[serde(alias = "allowedVariables")]
    allowed_variables: Option<StringSetInput>,
    #[serde(alias = "fsRoot")]
    fs_root: Option<String>,
    profile: Option<WasmResourceProfile>,
    limits: Option<WasmManifestLimits>,
    wasi: Option<WasmWasiPolicy>,
    #[serde(alias = "configSchema")]
    config_schema: Option<WasmConfigSchema>,
    signature: Option<WasmManifestSignature>,
    #[serde(alias = "expected_blake3")]
    blake3: Option<String>,
    #[serde(alias = "expected_sha256")]
    sha256: Option<String>,
  }

  fn json_to_config_value(v: &serde_json::Value) -> ConfigValue {
    match v {
      serde_json::Value::Null => ConfigValue::Null,
      serde_json::Value::Bool(b) => ConfigValue::Bool(*b),
      serde_json::Value::Number(n) => {
        if let Some(i) = n.as_i64() {
          ConfigValue::Int(i)
        } else {
          ConfigValue::Float(n.as_f64().unwrap_or(0.0))
        }
      }
      serde_json::Value::String(s) => ConfigValue::String(s.clone()),
      serde_json::Value::Array(arr) => ConfigValue::Array(arr.iter().map(json_to_config_value).collect()),
      serde_json::Value::Object(map) => ConfigValue::object(map.iter().map(|(k, v)| (k.clone(), json_to_config_value(v))).collect::<Vec<_>>()),
    }
  }

  fn normalize_config_schema_json(val: serde_json::Value) -> serde_json::Value {
    let serde_json::Value::Object(mut obj) = val else {
      return val;
    };
    let normalize_fields = |fields: serde_json::Map<String, serde_json::Value>| -> serde_json::Value {
      let mut out = serde_json::Map::with_capacity(fields.len());
      for (k, v) in fields {
        let norm = match v {
          serde_json::Value::String(s) => serde_json::json!({ "type": s }),
          serde_json::Value::Object(mut spec) => {
            if let Some(def) = spec.remove("default")
              && let Ok(cv_json) = serde_json::to_value(json_to_config_value(&def))
            {
              spec.insert("default".into(), cv_json);
            }
            serde_json::Value::Object(spec)
          }
          other => other,
        };
        out.insert(k, norm);
      }
      serde_json::Value::Object(out)
    };
    if let Some(serde_json::Value::Object(fields)) = obj.remove("fields") {
      obj.insert("fields".into(), normalize_fields(fields));
      return serde_json::Value::Object(obj);
    }
    let strict = obj.remove("strict").filter(serde_json::Value::is_boolean);
    let mut wrapped = serde_json::Map::new();
    if let Some(s) = strict {
      wrapped.insert("strict".into(), s);
    }
    wrapped.insert("fields".into(), normalize_fields(obj));
    serde_json::Value::Object(wrapped)
  }

  fn decl_to_json(entries: &[(String, ConfigValue)]) -> serde_json::Value {
    let mut map = serde_json::Map::with_capacity(entries.len());
    for (k, v) in entries {
      let strip = matches!(k.as_str(), "limits" | "wasi");
      let mut jv = config_value_to_json(v, strip);
      if matches!(k.as_str(), "config_schema" | "configSchema") {
        jv = normalize_config_schema_json(jv);
      }
      map.insert(k.clone(), jv);
    }
    serde_json::Value::Object(map)
  }

  fn config_value_to_json(val: &ConfigValue, strip_nulls: bool) -> serde_json::Value {
    match unwrap_raw(val) {
      ConfigValue::Null => serde_json::Value::Null,
      ConfigValue::Bool(b) => serde_json::Value::Bool(*b),
      ConfigValue::Int(i) => serde_json::Value::Number((*i).into()),
      ConfigValue::Float(f) => serde_json::Number::from_f64(*f).map(serde_json::Value::Number).unwrap_or(serde_json::Value::Null),
      ConfigValue::String(s) => serde_json::Value::String(s.clone()),
      ConfigValue::Array(items) => serde_json::Value::Array(items.iter().map(|it| config_value_to_json(it, false)).collect()),
      ConfigValue::Object(entries) => {
        let mut map = serde_json::Map::with_capacity(entries.len());
        for (k, v) in entries {
          let inner = unwrap_raw(v);
          if strip_nulls && matches!(inner, ConfigValue::Null) {
            continue;
          }
          map.insert(k.clone(), config_value_to_json(inner, false));
        }
        serde_json::Value::Object(map)
      }
      ConfigValue::JsExpr(e) => {
        let mut map = serde_json::Map::with_capacity(1);
        map.insert("__jsExpr".to_owned(), serde_json::Value::String(e.clone()));
        serde_json::Value::Object(map)
      }
      ConfigValue::Opaque(id) => serde_json::Value::Number((*id).into()),
      ConfigValue::RawValue(_) => unreachable!("unwrap_raw removes all RawValue wrappers"),
    }
  }

  pub fn parse_decl_wasm_manifest(decl: &ConfigValue) -> Result<WasmPluginManifest, CoreError> {
    resolve_decl_wasm_manifest_with_sidecar(decl, None)
  }

  pub(crate) fn resolve_decl_wasm_manifest_with_sidecar(decl: &ConfigValue, sidecar: Option<(PathBuf, WasmPluginManifest)>) -> Result<WasmPluginManifest, CoreError> {
    let spec = decl_name(decl);
    let logical = decl.spec_id().filter(|s| !s.trim().is_empty()).unwrap_or(&spec).to_owned();
    let (mut m, signed, sc_path) = match sidecar {
      Some((p, m)) => {
        let s = m.signature.is_some();
        (m, s, Some(p))
      }
      None => (WasmPluginManifest::new(logical.clone()), false, None),
    };
    let overlay: DeclManifestOverlay = match unwrap_raw(decl) {
      ConfigValue::Object(entries) => {
        let json = decl_to_json(entries);
        serde_json::from_value(json).map_err(|e| merr(&spec, e))?
      }
      _ => DeclManifestOverlay::default(),
    };
    let deny = |k: &str| {
      let p = sc_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
      merr(&spec, format!("inline `{k}` cannot alter signed sidecar {p}"))
    };
    let set = |k, v: Option<HashSet<String>>, dst: &mut HashSet<String>| -> Result<(), CoreError> {
      if let Some(v) = v {
        if signed && v != *dst {
          return Err(deny(k));
        }
        if !signed {
          *dst = v;
        }
      }
      Ok(())
    };
    set("inject", overlay.inject.map(InjectInput::into_set), &mut m.inject)?;
    set("events", overlay.events.map(StringSetInput::into_set), &mut m.allowed_events)?;
    set("allowed_outbound_hosts", overlay.allowed_outbound_hosts.map(StringSetInput::into_set), &mut m.allowed_outbound_hosts)?;
    set("allowed_env", overlay.allowed_env.map(StringSetInput::into_set), &mut m.allowed_env)?;
    set("allowed_kv_stores", overlay.allowed_kv_stores.map(StringSetInput::into_set), &mut m.allowed_kv_stores)?;
    set("allowed_variables", overlay.allowed_variables.map(StringSetInput::into_set), &mut m.allowed_variables)?;
    macro_rules! opt {
      ($k:expr, $val:expr => $dst:expr; $fill:expr) => {
        if let Some(v) = $val {
          if signed && $dst.as_ref() != Some(&v) && !($fill && $dst.is_none()) {
            return Err(deny($k));
          }
          $dst = Some(v);
        }
      };
    }
    opt!("fs_root", overlay.fs_root => m.fs_root; false);
    opt!("profile", overlay.profile => m.profile; false);
    opt!("limits", overlay.limits => m.limits; false);
    opt!("wasi", overlay.wasi => m.wasi; false);
    opt!("config_schema", overlay.config_schema => m.config_schema; false);
    opt!("signature", overlay.signature => m.signature; false);
    if let Some(raw) = overlay.blake3 {
      parse_blake3_hex(&raw).map_err(|e| merr(&spec, e))?;
      opt!("blake3", Some(raw.trim().to_ascii_lowercase()) => m.expected_blake3; true);
    }
    if let Some(raw) = overlay.sha256 {
      parse_sha256_hex(&raw).map_err(|e| merr(&spec, e))?;
      opt!("sha256", Some(raw.trim().to_ascii_lowercase()) => m.expected_sha256; true);
    }
    if m.name.trim().is_empty() {
      m.name = logical;
    }
    m.validate().map_err(|e| merr(&spec, e))?;
    Ok(m)
  }

  pub fn lower_config_value_to_entries(value: &ConfigValue) -> Result<Vec<WasmConfigEntry>, CoreError> {
    let ConfigValue::Object(entries) = unwrap_raw(value) else { return Ok(Vec::new()) };
    entries
      .iter()
      .map(|(k, v)| {
        let mut nodes = Vec::new();
        let value = lower_val(v, 0, &mut nodes)?;
        Ok(WasmConfigEntry { key: k.clone(), value, nodes })
      })
      .collect()
  }

  fn lower_val(val: &ConfigValue, depth: usize, nodes: &mut Vec<WasmConfigValue>) -> Result<WasmConfigValue, CoreError> {
    if depth > 32 || nodes.len() >= 2_048 {
      return Err(CoreError::custom("WASM config exceeds depth or node limit"));
    }
    let push = |v, ns: &mut Vec<WasmConfigValue>| -> Result<u32, CoreError> {
      let lv = lower_val(v, depth + 1, ns)?;
      let idx = ns.len() as u32;
      ns.push(lv);
      Ok(idx)
    };
    match unwrap_raw(val) {
      ConfigValue::Null => Ok(WasmConfigValue::Null),
      ConfigValue::Bool(b) => Ok(WasmConfigValue::Bool(*b)),
      ConfigValue::Int(i) => Ok(WasmConfigValue::Int(*i)),
      ConfigValue::Float(f) => Ok(WasmConfigValue::Float(*f)),
      ConfigValue::String(s) => Ok(WasmConfigValue::String(s.clone())),
      ConfigValue::Array(items) => Ok(WasmConfigValue::Array(items.iter().map(|it| push(it, nodes)).collect::<Result<_, _>>()?)),
      ConfigValue::Object(entries) => Ok(WasmConfigValue::Object(entries.iter().map(|(k, v)| Ok(WasmConfigField { key: k.clone(), node: push(v, nodes)? })).collect::<Result<_, CoreError>>()?)),
      o => Err(CoreError::custom(format!("unsupported WASM config kind: {}", o.kind()))),
    }
  }

  pub fn validate_decl_wasm_config(spec: &str, cfg: Option<&ConfigValue>, schema: &WasmConfigSchema) -> Result<(), CoreError> {
    let entries = match cfg {
      Some(v) if !matches!(unwrap_raw(v), ConfigValue::Null) => lower_config_value_to_entries(v)?,
      _ => Vec::new(),
    };
    schema.validate_config_entries(spec, &entries).map_err(|e| merr(spec, e))
  }

  // ── Runtime WASM plugin table & spawner ─────────────────────────────────

  #[derive(Clone)]
  pub struct ActiveWasmPlugin {
    pub path: PathBuf,
    pub specifier: String,
    pub component: Component,
    pub manifest: Arc<WasmPluginManifest>,
    pub observer: WasmPluginObserver,
    pub digest: Blake3Hash,
    pub signer_key_id: Option<Blake3Hash>,
  }

  #[derive(Default)]
  struct TableInner {
    by_path: HashMap<PathBuf, (ActiveWasmPlugin, usize)>,
    by_fiber: HashMap<u64, PathBuf>,
    ledger: IntegrityLedger,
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

  #[derive(Clone, Default)]
  pub struct WasmPluginTable {
    inner: Arc<Mutex<TableInner>>,
  }

  impl WasmPluginTable {
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
      lock(&self.inner).ledger.verify()
    }
    pub fn ledger_snapshot(&self) -> IntegrityLedger {
      lock(&self.inner).ledger.clone()
    }
    pub fn all(&self) -> Vec<ActiveWasmPlugin> {
      lock(&self.inner).by_path.values().map(|(p, _)| p.clone()).collect()
    }
    pub fn get(&self, path: &Path) -> Option<ActiveWasmPlugin> {
      let st = lock(&self.inner);
      st.by_path.get(path).or_else(|| std::fs::canonicalize(path).ok().and_then(|c| st.by_path.get(&c))).map(|(p, _)| p.clone())
    }
    pub fn remove_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
      let mut st = lock(&self.inner);
      let p = st.by_fiber.remove(&fiber_id)?;
      st.evict(&p)
    }
    pub fn record_for_fiber(&self, fiber_id: u64, plugin: ActiveWasmPlugin) {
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

  fn ensure_confined(path: &Path, base: &Path, label: &str) -> Result<PathBuf, String> {
    canonicalize_confined(base, path, false).map_err(|e| match e {
      ConfineError::BaseIo(io) => format!("canonicalize {}: {io}", base.display()),
      ConfineError::TargetIo(io) => format!("canonicalize `{label}`: {io}"),
      ConfineError::Escapes { base } => format!("`{label}` escapes {}", base.display()),
    })
  }

  pub(crate) fn resolve_confined_wasm_path(spec: &str, base_dir: Option<&Path>) -> Result<PathBuf, String> {
    let clean = strip_query_and_fragment(spec);
    let Some(base) = base_dir else {
      return if clean.starts_with("file://") {
        Url::parse(clean).map_err(|e| format!("INVALID_WASM_URL: `{spec}`: {e}"))?.to_file_path().map_err(|()| format!("INVALID_WASM_URL: `{spec}`"))
      } else {
        Ok(PathBuf::from(clean))
      };
    };
    let is_file = clean.len() >= 5 && clean[..5].eq_ignore_ascii_case("file:");
    let p = Path::new(clean);
    if clean.is_empty() || clean.contains('\0') || is_file || p.is_absolute() {
      return Err(format!("wasm `{spec}` must be relative to {}", base.display()));
    }
    if has_traversal_or_abs(p) {
      return Err(format!("wasm `{spec}` escapes {}", base.display()));
    }
    if !p.components().any(|c| matches!(c, PathComponent::Normal(_))) {
      return Err(format!("wasm `{spec}` has no file component"));
    }
    ensure_confined(&base.join(clean), base, spec)
  }

  fn load_confined_sidecar(wasm_path: &Path, base_dir: Option<&Path>) -> Result<Option<(PathBuf, WasmPluginManifest)>, String> {
    let Some(sp) = find_wasm_sidecar_manifest(wasm_path) else { return Ok(None) };
    if let Some(base) = base_dir {
      ensure_confined(&sp, base, &sp.display().to_string())?;
    }
    load_wasm_sidecar_manifest(wasm_path).map_err(|e| e.to_string())
  }

  #[derive(Clone)]
  pub(crate) struct WasmSpawnerState {
    pub(crate) loader: Arc<Mutex<Option<WasmPluginLoader>>>,
    pub(crate) profile: WasmResourceProfile,
    pub(crate) plugins: WasmPluginTable,
    pub(crate) base_dir: Option<PathBuf>,
  }

  impl WasmSpawnerState {
    pub(crate) fn new(loader: Option<WasmPluginLoader>, base_dir: Option<PathBuf>) -> Self {
      Self { loader: Arc::new(Mutex::new(loader)), profile: WasmResourceProfile::Minimal, plugins: WasmPluginTable::default(), base_dir }
    }
    fn loader(&self) -> Result<WasmPluginLoader, CoreError> {
      let mut g = lock(&self.loader);
      if let Some(ref l) = *g {
        return Ok(l.clone());
      }
      let l = WasmPluginLoader::with_profile(self.profile).map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))?;
      *g = Some(l.clone());
      Ok(l)
    }
  }

  fn prepare_wasm_decl(decl: &ConfigValue, name: &str, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>) -> Result<(PathBuf, WasmPluginManifest), HostError> {
    let path = resolve_confined_wasm_path(name, base_dir).map_err(|e| herr("WASM_PATH_OUTSIDE_BASE_DIR", e))?;
    let sidecar = load_confined_sidecar(&path, base_dir).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
    let manifest = resolve_decl_wasm_manifest_with_sidecar(decl, sidecar).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
    if let Some(ref s) = manifest.config_schema {
      validate_decl_wasm_config(name, decl.get("config"), s).map_err(|e| herr("INVALID_WASM_CONFIG", e))?;
    }
    if let Some(l) = loader {
      let pe = |e| herr("WASM_POLICY_DENIED", e);
      l.resolve_manifest_limits(&manifest).map_err(pe)?;
      l.resolve_manifest_wasi_policy(&manifest).map_err(pe)?;
      l.resolve_manifest_fs_root(&manifest).map_err(pe)?;
    }
    Ok((path, manifest))
  }

  pub(crate) fn validate_wasm_actions_sync(actions: &[GroupAction], base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, components: &ComponentMap) -> Result<(), HostError> {
    let ctx = (base_dir, loader, components);
    fn walk(decl: &ConfigValue, ctx: (Option<&Path>, Option<&WasmPluginLoader>, &ComponentMap), anc_dis: bool) -> Result<(), HostError> {
      let decl = unwrap_raw(decl);
      let (dis, name) = (anc_dis || is_decl_disabled(decl), decl_name(decl));
      if name == GROUP_NAME {
        for item in extract_group_items_slice(decl) {
          walk(item, ctx, dis)?;
        }
      } else if !dis && !ctx.2.contains(&name) && is_wasm_specifier(&name) {
        let _ = prepare_wasm_decl(decl, &name, ctx.0, ctx.1)?;
      }
      Ok(())
    }
    for a in actions {
      if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
        walk(config, ctx, false)?;
      }
    }
    Ok(())
  }

  pub(crate) async fn prevalidate_wasm_actions_async(actions: Vec<GroupAction>, base_dir: Option<PathBuf>, loader: Option<WasmPluginLoader>, components: ComponentMap) -> Result<(), HostError> {
    if !actions.iter().any(|a| matches!(a, GroupAction::Create { .. } | GroupAction::Update { .. })) {
      return Ok(());
    }
    tokio::task::spawn_blocking(move || validate_wasm_actions_sync(&actions, base_dir.as_deref(), loader.as_ref(), &components)).await.map_err(|e| herr("WASM_PREVALIDATE_JOIN_ERROR", e))?
  }

  pub(crate) fn spawn_wasm_inner_fiber(inner_ctx: &Context, decl: &ConfigValue, name: &str, decl_inject: Inject, wasm: &WasmSpawnerState) -> Result<Fiber, CoreError> {
    let loader = wasm.loader()?;
    let (path, manifest) = prepare_wasm_decl(decl, name, wasm.base_dir.as_deref(), Some(&loader)).map_err(|e| cerr(format!("{}: {}", e.code, e.message)))?;
    let manifest = Arc::new(manifest);
    let inject = merge_component_inject(&manifest.to_inject(), decl_inject);
    let shared = Arc::new((path, manifest, loader, wasm.plugins.clone(), name.to_owned()));
    let wrapper = Component::from_executor(Arc::new(move |ctx, raw_cfg| {
      let shared = Arc::clone(&shared);
      Box::pin(async move {
        let (path, manifest, loader, table, spec) = &*shared;
        let cur = raw_cfg.downcast::<ConfigValue>().map_err(|_| cerr("wasm config mismatch"))?;
        if is_decl_disabled(&cur) {
          return Ok(EffectOutput::None);
        }
        let compiled = loader.compile_file_with_manifest_async(path, manifest).await.map_err(|e| cerr(format!("WASM_COMPILE_FAILED: {e}")))?;
        let (digest, signer_key_id) = (compiled.digest(), compiled.signer_key_id());
        let wasm_cfg = match (compiled.abi_version(), cur.get("config")) {
          (WasmPluginAbiVersion::V1_0_0, Some(v)) => WasmPluginConfig::from_entries(&lower_config_value_to_entries(v)?).map_err(|e| cerr(format!("WASM_CONFIG_ENCODE_FAILED: {e}")))?,
          _ => WasmPluginConfig::empty(),
        };
        let observer = WasmPluginObserver::new();
        let component = loader.into_component_with_manifest(compiled, manifest, Some(observer.clone())).map_err(|e| cerr(format!("WASM_POLICY_DENIED: {e}")))?;
        let child = ctx.use_component_with(component.clone(), Arc::new(wasm_cfg), FiberOptions::default())?;
        child.await_active().await?;
        let fid = ctx.fiber().id();
        table.record_for_fiber(fid, ActiveWasmPlugin { path: path.clone(), specifier: spec.clone(), component, manifest: Arc::clone(manifest), observer, digest, signer_key_id });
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
}

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub use native::{ActiveWasmPlugin, WasmPluginTable, lower_config_value_to_entries, parse_decl_wasm_manifest, validate_decl_wasm_config};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub(crate) use native::{WasmSpawnerState, prevalidate_wasm_actions_async, spawn_wasm_inner_fiber, validate_wasm_actions_sync};

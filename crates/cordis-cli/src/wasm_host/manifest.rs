use super::{DeclarativeWasiHttpRoute, DeclarativeWasiMessagingTopic, cerr, decl_name, wasm_stem};
#[cfg(feature = "template")]
use crate::env::validate_rel_path;
use crate::{MAX_EVAL_DEPTH, MAX_EVAL_NODES, MAX_MANIFEST_FILE_BYTES, MAX_MANIFEST_YAML_EXPANDED_BYTES, ensure};
use cordis_core::CoreError;
use cordis_fs::{FsIntercept, FsPermissionSet, PathInput, resolve_path};
use cordis_logger::{LoggerIntercept, LoggerLevel};
use cordis_package_wasm::{WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmPluginManifest, WasmResourceProfile, WireConfigValue, is_wasm_path, parse_blake3_hex};
use cordis_spec::{SchemaType, value::ConfigValue};
#[cfg(feature = "template")]
use cordis_template::TemplateInterceptMeta;
use std::collections::HashSet;
#[cfg(all(feature = "runtime", feature = "template", not(target_arch = "wasm32")))]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use url::Url;
#[derive(Clone, Copy)]
enum F {
  Str,
  #[cfg(feature = "template")]
  Str1,
  Bool,
  AnyObj,
  StrArr,
  StrOrArr,
  StrObjOrArr,
  Inject,
  Enum(&'static [&'static str]),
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
impl F {
  fn ty(self) -> SchemaType {
    let s = SchemaType::string;
    let sa = || SchemaType::array(s()).build();
    match self {
      Self::Str => s(),
      #[cfg(feature = "template")]
      Self::Str1 => s().non_empty(),
      Self::Bool => SchemaType::boolean(),
      Self::AnyObj => SchemaType::object().lenient().build(),
      Self::StrArr => sa(),
      Self::StrOrArr => SchemaType::union([s(), sa()]),
      Self::StrObjOrArr => {
        let item = SchemaType::union([s(), SchemaType::object().lenient().build()]);
        SchemaType::union([item.clone(), SchemaType::array(item).build()])
      }
      Self::Inject => SchemaType::union([s(), sa(), SchemaType::object().lenient().build()]),
      Self::Enum(vs) => SchemaType::one_of(vs.iter().copied()),
    }
  }
}
pub use cordis_package_wasm::decl_wasm_manifest_schema;
#[cfg(feature = "template")]
fn template_service_config_schema() -> &'static SchemaType {
  static SCHEMA: LazyLock<SchemaType> = LazyLock::new(|| {
    let base = [SchemaField::new("template", F::Str1, true, Some("Relative template path to render")), SchemaField::new("stream", F::Bool, false, Some("Enable streaming HTML responses"))];
    let det = build_object_schema(false, &base);
    let item = build_object_schema(false, &[SchemaField::new("path", F::Str1, true, Some("HTTP route path starting with `/`")), base[0], base[1]]);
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
  if depth > MAX_EVAL_DEPTH {
    return Err(fserr(format!("config nesting depth exceeds maximum of {MAX_EVAL_DEPTH}")));
  }
  match v {
    ConfigValue::Array(xs) => xs.iter().try_for_each(|x| check_config_depth(x, depth + 1)),
    ConfigValue::Object(es) => es.iter().try_for_each(|(_, x)| check_config_depth(x, depth + 1)),
    _ => Ok(()),
  }
}
fn norm_fs_dir(raw: &str) -> Result<Url, CoreError> {
  let t = raw.trim();
  ensure(!t.is_empty(), || fserr("empty path"))?;
  let mut url = resolve_path(PathInput::from(t), None).map_err(|e| fserr(format!("invalid path `{t}`: {e}")))?;
  _ = (url.set_query(None), url.set_fragment(None), crate::ensure_url_trailing_slash(&mut url));
  Ok(url)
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
#[derive(Clone, Copy)]
struct SchemaField<'a> {
  name: &'a str,
  kind: F,
  required: bool,
  description: Option<&'a str>,
}
impl<'a> SchemaField<'a> {
  const fn new(name: &'a str, kind: F, required: bool, description: Option<&'a str>) -> Self {
    Self { name, kind, required, description }
  }
}
fn build_object_schema(lenient: bool, fields: &[SchemaField<'_>]) -> SchemaType {
  let base = if lenient { SchemaType::object().lenient() } else { SchemaType::object() };
  fields
    .iter()
    .fold(base, |b, f| {
      let b = b.field(f.name, f.kind.ty(), f.required);
      if let Some(d) = f.description { b.with_description(d) } else { b }
    })
    .build()
}
fn builtin_schemas() -> &'static [SchemaType; 2] {
  static SCHEMAS: LazyLock<[SchemaType; 2]> = LazyLock::new(|| {
    let arr_of = |t: SchemaType| SchemaType::array(t).build();
    let plugin_spec = build_object_schema(
      true,
      &[
        SchemaField::new("id", F::Str, false, Some("Unique plugin instance identifier")),
        SchemaField::new("name", F::Str, true, Some("Built-in @cordisjs/* service name or .wasm plugin path")),
        SchemaField::new("fs_root", F::Str, false, Some("Confined filesystem root for WASM plugin")),
        SchemaField::new("disabled", F::Bool, false, Some("Disable this plugin entry")),
        SchemaField::new("config", F::AnyObj, false, Some("Plugin or service configuration object")),
        SchemaField::new("limits", F::AnyObj, false, Some("WASM resource limit overrides")),
        SchemaField::new("wasi", F::AnyObj, false, Some("WASI capability policy")),
        SchemaField::new("inject", F::Inject, false, Some("Host services injected into the plugin")),
        SchemaField::new("profile", F::Enum(&["minimal", "standard", "polyglot"]), false, None),
        SchemaField::new("allowed_events", F::StrOrArr, false, Some("Allowed event topics for the WASM plugin")),
        SchemaField::new("allowed_outbound_hosts", F::StrOrArr, false, Some("Allowed outbound HTTP hosts for the WASM plugin")),
        SchemaField::new("allowed_env", F::StrOrArr, false, Some("Allowed environment variables for the WASM plugin")),
        SchemaField::new("allowed_kv_stores", F::StrOrArr, false, Some("Allowed WASI key-value stores for the WASM plugin")),
        SchemaField::new("allowed_blob_containers", F::StrOrArr, false, Some("Allowed WASI blobstore containers for the WASM plugin")),
        SchemaField::new("allowed_variables", F::StrOrArr, false, Some("Allowed WASI config variables for the WASM plugin")),
        SchemaField::new("allowed_provides", F::StrOrArr, false, Some("Allowed Cordis services provided by the WASM plugin")),
        SchemaField::new("allowed_messaging_topics", F::StrOrArr, false, Some("Allowed WASI messaging topic patterns for the WASM plugin")),
        SchemaField::new("allowed_sql_databases", F::StrOrArr, false, Some("Allowed WASI SQL databases for the WASM plugin")),
        SchemaField::new("allowed_secrets", F::StrOrArr, false, Some("Allowed wasmcloud:secrets keys for the WASM plugin")),
        SchemaField::new("allowed_secret_reveals", F::StrOrArr, false, Some("Allowed wasmcloud:secrets keys permitted to be revealed by the WASM plugin")),
        SchemaField::new("messaging_topics", F::StrObjOrArr, false, Some("Declarative WASI messaging topic subscriptions")),
        SchemaField::new("messaging_queue_group", F::Str, false, Some("Default WASI messaging queue group for subscriptions")),
        SchemaField::new("routes", F::StrObjOrArr, false, Some("Declarative WASI HTTP routes")),
        SchemaField::new("config_schema", F::AnyObj, false, Some("Inline WASM plugin configuration schema")),
        SchemaField::new("blake3", F::Str, false, Some("Expected BLAKE3 digest of the .wasm artifact")),
        SchemaField::new("manifest", F::AnyObj, false, Some("Inline WASM plugin manifest overrides")),
        SchemaField::new("source", F::Str, false, Some("Inline WASM plugin source directory")),
        SchemaField::new("toolchain", F::Enum(&["auto", "rust", "c", "cpp", "go", "js", "ts", "python"]), false, None),
        SchemaField::new("world", F::Enum(&["plugin", "wasi-http", "wasi-cloud", "wasi-messaging-handler"]), false, None),
        SchemaField::new("wit_dir", F::Str, false, Some("WIT directory path relative to `source`")),
        SchemaField::new("watch_extensions", F::StrOrArr, false, None),
        SchemaField::new("build", F::StrOrArr, false, None),
      ],
    );
    let plugin_build = build_object_schema(
      true,
      &[
        SchemaField::new("source", F::Str, true, Some("Plugin source directory")),
        SchemaField::new("sign_key", F::Str, false, Some("ML-DSA-65 signing secret key path")),
        SchemaField::new("output", F::Str, true, Some("Output .wasm artifact path")),
        SchemaField::new("artifact", F::Str, false, Some("Intermediate built .wasm artifact path")),
        SchemaField::new("id", F::Str, false, None),
        SchemaField::new("toolchain", F::Enum(&["auto", "rust", "c", "cpp", "go", "js", "ts", "python"]), false, None),
        SchemaField::new("world", F::Enum(&["plugin", "wasi-http", "wasi-cloud", "wasi-messaging-handler"]), false, None),
        SchemaField::new("wit_dir", F::Str, false, Some("WIT directory path relative to `source`")),
        SchemaField::new("watch", F::StrOrArr, false, Some("Glob patterns relative to `source` to watch for rebuilds")),
        SchemaField::new("watch_ignore", F::StrOrArr, false, None),
        SchemaField::new("ignore_dirs", F::StrOrArr, false, None),
        SchemaField::new("watch_extensions", F::StrOrArr, false, None),
        SchemaField::new("build", F::StrOrArr, false, None),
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
        SchemaField::new("mode", F::Str, false, Some("Environment mode name (e.g. development, production)")),
        SchemaField::new("env_dir", F::Str, false, Some("Directory containing .env files")),
        SchemaField::new("env_file_path", F::StrArr, false, Some("Explicit .env file paths")),
        SchemaField::new("env_prefix", F::StrArr, false, Some("Allowed environment variable prefixes")),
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
pub(super) fn resolve_decl_wasm_manifest_with_sidecar(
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
      ("allowed_blob_containers", &["allowed_blob_containers", "allowedBlobContainers"], &mut m.allowed_blob_containers),
      ("allowed_variables", &["allowed_variables", "allowedVariables"], &mut m.allowed_variables),
      ("allowed_provides", &["allowed_provides", "allowedProvides"], &mut m.allowed_provides),
      ("allowed_messaging_topics", &["allowed_messaging_topics", "allowedMessagingTopics"], &mut m.allowed_messaging_topics),
      ("allowed_sql_databases", &["allowed_sql_databases", "allowedSqlDatabases"], &mut m.allowed_sql_databases),
      ("allowed_secrets", &["allowed_secrets", "allowedSecrets"], &mut m.allowed_secrets),
      ("allowed_secret_reveals", &["allowed_secret_reveals", "allowedSecretReveals"], &mut m.allowed_secret_reveals),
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
  if let Some(deps) = deser::<Vec<cordis_package_wasm::WasmManifestDependency>>(obj, "dependencies", true, true, spec)? {
    ensure(!(signed && deps != m.dependencies), || deny("dependencies"))?;
    if !signed {
      m.dependencies = deps;
    }
  }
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
          (method.as_deref().map(str::trim).filter(|m| !m.is_empty()).unwrap_or("GET").to_owned(), path.as_deref().map_or_default(str::trim).to_owned(), max_body_bytes.unwrap_or(0))
        }
      };
      let method = canonical_http_method(&method_raw).ok_or_else(|| cerr(format!("WASI_HTTP_ROUTE_INVALID: unsupported HTTP method `{method_raw}`")))?;
      ensure(!path_raw.is_empty() && path_raw.starts_with('/') && !path_raw.contains('\0'), || cerr(format!("WASI_HTTP_ROUTE_INVALID: route path `{path_raw}` must start with `/`")))?;
      Ok(DeclarativeWasiHttpRoute { method: method.to_owned(), path: path_raw, max_body_bytes })
    })
    .collect()
}
fn parse_decl_wasi_messaging_topic_entry(item: &ConfigValue) -> Result<(&str, Option<&str>), CoreError> {
  match item {
    ConfigValue::String(s) => Ok((s.as_str(), None)),
    ConfigValue::Object(obj) => {
      reject_unknown_keys(obj, &["topic", "queue_group", "queueGroup"]).map_err(|e| cerr(format!("WASI_MESSAGING_TOPIC_INVALID: {e}")))?;
      let topic = match obj.get("topic") {
        Some(ConfigValue::String(s)) => s.as_str(),
        Some(other) => return Err(cerr(format!("WASI_MESSAGING_TOPIC_INVALID: expected string for topic, got {}", other.kind()))),
        None => return Err(cerr("WASI_MESSAGING_TOPIC_INVALID: missing required `topic` field")),
      };
      let queue_group = match obj.get("queue_group").or_else(|| obj.get("queueGroup")) {
        None | Some(ConfigValue::Null) => None,
        Some(ConfigValue::String(g)) => Some(g.as_str()),
        Some(other) => return Err(cerr(format!("WASI_MESSAGING_TOPIC_INVALID: expected string for queue_group, got {}", other.kind()))),
      };
      Ok((topic, queue_group))
    }
    other => Err(cerr(format!("WASI_MESSAGING_TOPIC_INVALID: expected string or object, got {}", other.kind()))),
  }
}
pub fn parse_decl_wasi_messaging_topics(decl: &ConfigValue) -> Result<Vec<DeclarativeWasiMessagingTopic>, CoreError> {
  let default_group = match [Some(decl), decl.get("manifest")].into_iter().flatten().find_map(|v| ["messaging_queue_group", "messagingQueueGroup"].into_iter().find_map(|k| v.get(k))) {
    None | Some(ConfigValue::Null) => None,
    Some(ConfigValue::String(g)) => {
      cordis_package_wasm::validate_queue_group(g).map_err(|e| cerr(format!("WASI_MESSAGING_TOPIC_INVALID: {e}")))?;
      Some(g.as_str())
    }
    Some(other) => return Err(cerr(format!("WASI_MESSAGING_TOPIC_INVALID: expected string for messaging_queue_group, got {}", other.kind()))),
  };
  let Some(raw) = [Some(decl), decl.get("manifest")].into_iter().flatten().find_map(|v| ["messaging_topics", "messagingTopics"].into_iter().find_map(|k| v.get(k))) else {
    return Ok(Vec::new());
  };
  let entries: Vec<(&str, Option<&str>)> = match raw {
    ConfigValue::Null => return Ok(Vec::new()),
    ConfigValue::String(_) | ConfigValue::Object(_) => vec![parse_decl_wasi_messaging_topic_entry(raw)?],
    ConfigValue::Array(xs) => xs.iter().map(parse_decl_wasi_messaging_topic_entry).collect::<Result<_, _>>()?,
    other => return Err(cerr(format!("WASI_MESSAGING_TOPIC_INVALID: expected string, object, or array, got {}", other.kind()))),
  };
  let mut seen = HashSet::with_capacity(entries.len());
  let mut out = Vec::with_capacity(entries.len());
  for (raw_topic, entry_group) in entries {
    cordis_package_wasm::validate_messaging_topic_pattern(raw_topic).map_err(|e| cerr(format!("WASI_MESSAGING_TOPIC_INVALID: {e}")))?;
    let queue_group = match entry_group {
      Some(g) => {
        cordis_package_wasm::validate_queue_group(g).map_err(|e| cerr(format!("WASI_MESSAGING_TOPIC_INVALID: {e}")))?;
        Some(g)
      }
      None => default_group,
    };
    if seen.insert((raw_topic, queue_group)) {
      out.push(DeclarativeWasiMessagingTopic { topic: raw_topic.to_owned(), queue_group: queue_group.map(str::to_owned) });
    }
  }
  Ok(out)
}
pub fn validate_decl_wasi_messaging_topics(topics: &[DeclarativeWasiMessagingTopic], manifest: &WasmPluginManifest) -> Result<(), CoreError> {
  if topics.is_empty() {
    return Ok(());
  }
  let matcher = cordis_package_wasm::MessagingTopicMatcher::compile(manifest.allowed_messaging_topics.iter().map(String::as_str)).map_err(|e| cerr(format!("WASI_MESSAGING_TOPIC_INVALID: {e}")))?;
  for entry in topics {
    ensure(matcher.is_pattern_allowed(&entry.topic), || {
      cerr(format!("WASI_MESSAGING_TOPIC_DENIED: messaging topic `{}` is not allowed by allowed_messaging_topics for `{}`", entry.topic, manifest.name))
    })?;
  }
  Ok(())
}
pub(crate) fn walk_wasm_decls<'a, E>(tree: &'a [ConfigValue], mut visit: impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject) -> Result<(), E>) -> Result<(), E> {
  tree.iter().try_for_each(|item| walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |decl, es, disabled| if !disabled { visit(decl, es) } else { Ok(()) }))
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

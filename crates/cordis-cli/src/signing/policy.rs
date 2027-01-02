use crate::{DEFAULT_WASM_BUILD_TARGET, SUPPORTED_WIT_WORLDS, ensure};
use cordis_integrity::TrustStore;
use cordis_package_wasm::{find_forbidden_native_extension, is_wasm_path};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_IGNORED_WATCH_DIRS: &[&str] =
  &["target", ".git", ".hg", ".svn", "dist", "build", "out", "gen", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", ".ruff_cache"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginPolicyError {
  pub path: String,
  pub reason: String,
}

impl std::fmt::Display for PluginPolicyError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "plugin policy violation for {:?}: {}", self.path, self.reason)
  }
}
impl std::error::Error for PluginPolicyError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildRunOptions {
  pub target: String,
  pub world: Option<String>,
  pub release: bool,
  pub jobs: Option<usize>,
  pub sign_key: Option<String>,
  pub provenance: bool,
  pub builder_id: Option<String>,
  pub build_type: Option<String>,
}

impl Default for BuildRunOptions {
  fn default() -> Self {
    Self { target: DEFAULT_WASM_BUILD_TARGET.into(), world: None, release: false, jobs: None, sign_key: None, provenance: false, builder_id: None, build_type: None }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedRustCratePolicy {
  pub name: String,
  pub version: String,
  pub checksum: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginToolchain {
  Auto,
  Rust,
  C,
  Cpp,
  Go,
  Js,
  Ts,
  Python,
}

impl PluginToolchain {
  pub fn parse(raw: &str) -> Result<Self, String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
      "auto" => Ok(Self::Auto),
      "cargo" => Ok(Self::Rust),
      "tinygo" => Ok(Self::Go),
      _ => match crate::scaffold::PluginLang::from_name(&norm) {
        Some(crate::scaffold::PluginLang::Rust) => Ok(Self::Rust),
        Some(crate::scaffold::PluginLang::C) => Ok(Self::C),
        Some(crate::scaffold::PluginLang::Cpp) => Ok(Self::Cpp),
        Some(crate::scaffold::PluginLang::Go) => Ok(Self::Go),
        Some(crate::scaffold::PluginLang::Js) => Ok(Self::Js),
        Some(crate::scaffold::PluginLang::Ts) => Ok(Self::Ts),
        Some(crate::scaffold::PluginLang::Python) => Ok(Self::Python),
        None => Err(format!(
          "unsupported plugin toolchain \"{norm}\" (built-in presets: auto, rust, c, cpp, go, js, ts, python; for other languages, configure an explicit `build: [...]` command in cordis.yml)"
        )),
      },
    }
  }
  pub const fn as_str(self) -> &'static str {
    ["auto", "rust", "c", "cpp", "go", "js", "ts", "python"][self as usize]
  }
}

impl std::fmt::Display for PluginToolchain {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(self.as_str())
  }
}

fn de_str_or_vec<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
  #[derive(Deserialize)]
  #[serde(untagged)]
  enum OneOrMany {
    One(String),
    Many(Vec<String>),
    Null,
  }
  Ok(match OneOrMany::deserialize(d)? {
    OneOrMany::One(s) => vec![s],
    OneOrMany::Many(v) => v,
    OneOrMany::Null => Vec::new(),
  })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginBuildConfig {
  #[serde(default)]
  pub id: Option<String>,
  pub source: String,
  #[serde(default)]
  pub toolchain: Option<PluginToolchain>,
  #[serde(default)]
  pub world: Option<String>,
  #[serde(default)]
  pub wit_dir: Option<String>,
  #[serde(default)]
  pub sign_key: Option<String>,
  #[serde(default, deserialize_with = "de_str_or_vec")]
  pub watch: Vec<String>,
  #[serde(default, deserialize_with = "de_str_or_vec")]
  pub watch_ignore: Vec<String>,
  #[serde(default, deserialize_with = "de_str_or_vec")]
  pub ignore_dirs: Vec<String>,
  #[serde(default, deserialize_with = "de_str_or_vec")]
  pub watch_extensions: Vec<String>,
  #[serde(default, deserialize_with = "de_str_or_vec")]
  pub build: Vec<String>,
  #[serde(alias = "name")]
  pub output: String,
  #[serde(default)]
  pub artifact: Option<String>,
  #[serde(default)]
  pub allowed_crates: Vec<AllowedRustCratePolicy>,
}

impl PluginBuildConfig {
  pub fn validate(&self) -> Result<(), PluginPolicyError> {
    let perr = |r: &str| PluginPolicyError { path: self.output.clone(), reason: r.into() };
    ensure(!self.source.trim().is_empty(), || perr("plugin build `source` path cannot be empty"))?;
    validate_wasm_plugin_path(&self.output)?;
    self.artifact.as_deref().map_or(Ok(()), validate_wasm_plugin_path)?;
    self.world.as_deref().map_or(Ok(()), |w| validate_wit_world(w).map(|_| ()).map_err(|r| perr(&r)))?;
    if let Some(wit_dir) = self.wit_dir.as_deref() {
      let trimmed = wit_dir.trim();
      ensure(!trimmed.is_empty(), || perr("plugin build `wit_dir` path cannot be empty"))?;
      ensure(!wit_dir.contains('\0'), || perr("plugin build `wit_dir` path cannot contain NUL bytes"))?;
      ensure(!trimmed.starts_with('-'), || perr("plugin build `wit_dir` path cannot start with `-`"))?;
      let p = Path::new(trimmed);
      let is_abs_or_prefixed = p.is_absolute()
        || trimmed.starts_with(['/', '\\'])
        || (trimmed.len() >= 2 && trimmed.as_bytes()[0].is_ascii_alphabetic() && trimmed.as_bytes()[1] == b':')
        || p.components().any(|c| matches!(c, std::path::Component::RootDir | std::path::Component::Prefix(_)));
      ensure(!is_abs_or_prefixed, || perr("plugin build `wit_dir` path must be relative"))?;
    }
    ensure(!self.sign_key.as_deref().is_some_and(|s| s.trim().is_empty()), || perr("plugin build `sign_key` path cannot be empty"))?;
    ensure(!self.watch.iter().any(|p| p.trim().is_empty()), || perr("plugin build `watch` pattern cannot be empty"))?;
    ensure(!self.build.first().is_some_and(|p| p.trim().is_empty()), || perr("plugin build command program (argv[0]) cannot be empty"))?;
    for entry in &self.allowed_crates {
      let (n, v, c) = (entry.name.trim(), entry.version.trim(), entry.checksum.trim());
      ensure(!n.is_empty() && !v.is_empty(), || perr("plugin build `allowed_crates` entry requires non-empty `name` and `version`"))?;
      ensure(c.len() == 64 && c.bytes().all(|b| b.is_ascii_hexdigit()), || perr("plugin build `allowed_crates` entry requires a 64-character hex `checksum`"))?;
    }
    Ok(())
  }
}

pub fn validate_wit_world(raw: &str) -> Result<&'static str, String> {
  let t = raw.trim();
  SUPPORTED_WIT_WORLDS.iter().copied().find(|&w| w == t).ok_or_else(|| format!("unsupported WIT world \"{t}\" (expected: {})", SUPPORTED_WIT_WORLDS.join(", ")))
}

pub(crate) fn is_oci_plugin_ref(path: &str) -> bool {
  path.trim().starts_with("oci://")
}

pub(crate) fn validate_oci_plugin_ref(path: &str) -> Result<(), String> {
  let raw = path.trim().strip_prefix("oci://").ok_or_else(|| format!("expected `oci://` plugin reference, got `{path}`"))?.trim();
  if raw.is_empty() {
    return Err("empty OCI plugin reference after `oci://`".into());
  }
  #[cfg(all(feature = "http", feature = "json"))]
  {
    crate::oci::OciReference::parse(raw).map(|_| ())
  }
  #[cfg(not(all(feature = "http", feature = "json")))]
  {
    if raw.len() > 1024 || raw.bytes().any(|b| b <= b' ' || b == 0x7f) || raw.contains("..") {
      return Err(format!("invalid OCI reference `{raw}`"));
    }
    Ok(())
  }
}

pub fn validate_wasm_plugin_path(path: &str) -> Result<(), PluginPolicyError> {
  let (t, perr) = (path.trim(), |r: String| PluginPolicyError { path: path.into(), reason: r });
  ensure(!t.is_empty(), || perr("plugin path cannot be empty".into()))?;
  if is_oci_plugin_ref(t) {
    return validate_oci_plugin_ref(t).map_err(perr);
  }
  let clean = t.split(['?', '#']).next().unwrap_or(t);
  ensure(!cordis_fs::has_traversal_or_abs(Path::new(clean)), || perr("plugin path must be relative without `..` traversal or absolute prefix".into()))?;
  if let Some(ext) = find_forbidden_native_extension(t) {
    return Err(perr(format!("native plugin/addon ({ext}) is forbidden; only .wasm plugins are allowed")));
  }
  ensure(is_wasm_path(t), || perr("only .wasm plugin modules are supported".into()))
}

pub(super) fn merge_trust_stores_from_paths<F, M>(paths: &[String], mut load: F, merge_err: M) -> Result<TrustStore, String>
where
  F: FnMut(&str) -> Result<(PathBuf, TrustStore), String>,
  M: Fn(&Path, cordis_integrity::IntegrityError) -> String,
{
  let mut store = TrustStore::new();
  for raw in paths {
    let (resolved, loaded) = load(raw)?;
    store.try_extend_from(loaded).map_err(|e| merge_err(&resolved, e))?;
  }
  Ok(store)
}

pub fn load_trust_store_from_paths(paths: &[String], base: Option<&Path>) -> Result<TrustStore, String> {
  load_trust_store_from_paths_with_fallback(paths, base, None)
}

pub fn load_trust_store_from_paths_with_fallback(paths: &[String], primary_base: Option<&Path>, fallback_base: Option<&Path>) -> Result<TrustStore, String> {
  merge_trust_stores_from_paths(
    paths,
    |raw| {
      let res = if Path::new(raw).is_absolute() {
        PathBuf::from(raw)
      } else {
        let primary = primary_base.map_or_else(|| PathBuf::from(raw), |b| cordis_fs::resolve_relative_path(b, raw));
        if primary.exists() { primary } else { fallback_base.map(|fb| cordis_fs::resolve_relative_path(fb, raw)).filter(|s| s.exists()).unwrap_or(primary) }
      };
      let loaded = cordis_package_wasm::load_trust_store_from_path(&res).map_err(|e| format!("load trust key: {e}"))?;
      Ok((res, loaded))
    },
    |_, e| format!("merge trust store: {e}"),
  )
}

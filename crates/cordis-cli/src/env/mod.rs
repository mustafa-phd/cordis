use crate::ensure;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use cordis_fs::{CapDir, has_traversal_or_abs, is_symlink_io_error, open_dir_leaf_nofollow, read_bounded_string_display, read_bounded_string_in_dir};
use cordis_integrity::FxHashMap;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EnvConfig {
  pub populate: bool,
  pub mode: Option<String>,
  pub env_dir: Option<String>,
  pub env_file_path: Vec<String>,
  pub env_prefix: Vec<String>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoadedEnv {
  pub env: EnvMap,
  pub file_keys: Vec<String>,
  pub diagnostics: Vec<EnvParseDiagnostic>,
  pub sources: BTreeMap<String, EnvValueSource>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EnvLoadOptions {
  pub mode: Option<String>,
  pub env_files: Vec<String>,
  pub no_env: bool,
  pub env_prefix: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvParseDiagnostic {
  pub file: Option<String>,
  pub line: usize,
  pub kind: EnvParseDiagnosticKind,
  pub message: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedEnvEntry {
  pub key: String,
  pub value: String,
  pub line: usize,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedDotenv {
  pub entries: Vec<ParsedEnvEntry>,
  pub diagnostics: Vec<EnvParseDiagnostic>,
}
#[cfg(feature = "runtime")]
#[derive(Debug, Clone, PartialEq)]
pub struct CliEnvResult {
  pub loaded: LoadedEnv,
  pub disabled: bool,
  pub mode: String,
}
pub const DEFAULT_MAX_ENV_FILE_BYTES: usize = 1024 * 1024;
pub const DEFAULT_ENV_PREFIX: &str = "CORDIS";
pub trait ExpandHooks {
  fn max_depth(&self) -> usize;
  fn max_bytes(&self) -> Option<usize> {
    None
  }
  fn escape_backslash_dollar(&self) -> bool {
    false
  }
  fn escape_double_dollar_brace(&self) -> bool {
    false
  }
  fn expand_unbraced(&self) -> bool {
    false
  }
  fn on_depth_exceeded(&mut self);
  fn resolve_braced(&mut self, expr: &str, out: &mut String, depth: usize) -> Option<bool>;
  fn resolve_unbraced(&mut self, _name: &str, _out: &mut String, _depth: usize) -> bool {
    false
  }
}
pub trait FileReader {
  fn read_to_string(&self, path: &str) -> Result<String, EnvError>;
}
impl EnvMap {
  pub fn new(values: BTreeMap<String, String>) -> Self {
    Self { values }
  }
  pub fn get(&self, key: &str) -> Option<&str> {
    self.values.get(key).map(String::as_str)
  }
  pub fn is_empty(&self) -> bool {
    self.values.is_empty()
  }
  pub fn as_map(&self) -> &BTreeMap<String, String> {
    &self.values
  }
}
impl fmt::Debug for EnvMap {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_map().entries(self.values.iter().map(|(k, v)| (k, if is_sensitive_key(k) { "[REDACTED]" } else { v.as_str() }))).finish()
  }
}
pub(super) const ENV_KEYS_CASE_INSENSITIVE: bool = cfg!(windows);
pub(super) fn env_key_norm(key: &str, case_insensitive: bool) -> Cow<'_, str> {
  if case_insensitive && key.bytes().any(|b| b.is_ascii_lowercase()) { Cow::Owned(key.to_ascii_uppercase()) } else { Cow::Borrowed(key) }
}
fn lookup_process_env<'a>(process_env: &'a BTreeMap<String, String>, key: &str, case_insensitive: bool) -> Option<&'a str> {
  process_env.get(key).map(String::as_str).or_else(|| case_insensitive.then(|| process_env.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.as_str())).flatten())
}
fn effective_mode_str_ci<'a>(mode: Option<&'a str>, process_env: &'a BTreeMap<String, String>, case_insensitive: bool) -> &'a str {
  mode.map(str::trim).filter(|m| !m.is_empty()).or_else(|| lookup_process_env(process_env, "CORDIS_ENV", case_insensitive).map(str::trim).filter(|m| !m.is_empty())).unwrap_or("development")
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn effective_mode_str<'a>(mode: Option<&'a str>, process_env: &'a BTreeMap<String, String>) -> &'a str {
  effective_mode_str_ci(mode, process_env, ENV_KEYS_CASE_INSENSITIVE)
}
pub fn extract_process_env(loaded: &LoadedEnv) -> BTreeMap<String, String> {
  loaded.env.as_map().iter().filter(|(k, _)| loaded.sources.get(*k) == Some(&EnvValueSource::ProcessEnv)).map(|(k, v)| (k.clone(), v.clone())).collect()
}
pub fn push_str_capped(out: &mut String, s: &str, max_bytes: Option<usize>) -> bool {
  let Some(cap) = max_bytes else { return (out.push_str(s), false).1 };
  let rem = cap.saturating_sub(out.len());
  let cut = if s.len() <= rem { s.len() } else { s.floor_char_boundary(rem) };
  out.push_str(&s[..cut]);
  out.len() >= cap || cut < s.len()
}
fn match_brace(b: &[u8], open: usize, esc_bs: bool, bmap: &mut Option<FxHashMap<usize, usize>>) -> Option<usize> {
  if let Some(map) = bmap.as_ref() {
    return map.get(&open).copied();
  }
  fn scan(b: &[u8], mut idx: usize, esc_bs: bool, mut on_tok: impl FnMut(usize, bool) -> bool) -> Option<usize> {
    while idx < b.len() {
      match b[idx] {
        b'\\' if esc_bs && idx + 1 < b.len() => idx += 2,
        b'$' if b.get(idx + 1) == Some(&b'{') => _ = (on_tok(idx, true), idx += 2),
        b'}' if on_tok(idx, false) => return Some(idx),
        _ => idx += 1,
      }
    }
    None
  }
  let mut depth = 1usize;
  if let Some(close) = scan(b, open + 2, esc_bs, |_, is_open| if is_open { (depth += 1, false).1 } else { (depth -= 1, depth == 0).1 }) {
    return Some(close);
  }
  let (mut st, mut map) = (vec![open], FxHashMap::default());
  scan(b, open + 2, esc_bs, |pos, is_open| (if is_open { st.push(pos) } else { _ = st.pop().map(|o| map.insert(o, pos)) }, false).1);
  *bmap = Some(map);
  None
}
pub fn expand_template(input: &str, out: &mut String, depth: usize, hooks: &mut impl ExpandHooks) -> bool {
  let true = depth < hooks.max_depth() else { return (hooks.on_depth_exceeded(), false).1 };
  let (b, cap) = (input.as_bytes(), hooks.max_bytes());
  let Some(first_dollar) = b.iter().position(|&c| c == b'$') else { return push_str_capped(out, input, cap) };
  let (esc_bs, esc_dd, unbraced) = (hooks.escape_backslash_dollar(), hooks.escape_double_dollar_brace(), hooks.expand_unbraced());
  let (mut bmap, mut lit) = (None::<FxHashMap<usize, usize>>, 0);
  let mut i = if esc_bs && first_dollar > 0 && b[first_dollar - 1] == b'\\' { first_dollar - 1 } else { first_dollar };
  let flush = |out: &mut String, a: usize, z: usize| a < z && push_str_capped(out, &input[a..z], cap);
  while i < b.len() {
    if esc_bs && b[i] == b'\\' && b.get(i + 1) == Some(&b'$') {
      let false = (flush(out, lit, i) || push_str_capped(out, "$", cap)) else { return true };
      (i, lit) = (i + 2, i + 2);
    } else if b[i] != b'$' {
      let Some(rel) = b[i + 1..].iter().position(|&c| c == b'$') else { break };
      let next = i + 1 + rel;
      i = if esc_bs && b[next - 1] == b'\\' { next - 1 } else { next };
    } else if esc_dd && b.get(i + 1..i + 3) == Some(b"${".as_slice()) {
      let false = (flush(out, lit, i) || push_str_capped(out, "${", cap)) else { return true };
      (i, lit) = (i + 3, i + 3);
    } else if b.get(i + 1) == Some(&b'{') {
      let Some(close) = match_brace(b, i, esc_bs, &mut bmap) else {
        (i += 1);
        continue;
      };
      let false = flush(out, lit, i) else { return true };
      match hooks.resolve_braced(&input[i + 2..close], out, depth) {
        Some(true) => return true,
        Some(false) => (i, lit) = (close + 1, close + 1),
        None => {
          let false = push_str_capped(out, "$", cap) else { return true };
          (i, lit) = (i + 1, i + 1);
        }
      }
    } else if unbraced && b.get(i + 1).is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_') {
      let end = (i + 2..b.len()).find(|&k| !b[k].is_ascii_alphanumeric() && b[k] != b'_').unwrap_or(b.len());
      let false = (flush(out, lit, i) || hooks.resolve_unbraced(&input[i + 1..end], out, depth)) else { return true };
      (i, lit) = (end, end);
    } else {
      i += 1;
    }
  }
  flush(out, lit, b.len())
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvValueSource {
  File { file: String, line: usize },
  ProcessEnv,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvError {
  NotFound(String),
  PermissionDenied(String),
  Io(String),
  Config(String),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvParseDiagnosticKind {
  MissingSeparator,
  InvalidKey,
  UnclosedQuote,
}
impl Default for EnvLoadOptions {
  fn default() -> Self {
    Self { mode: None, env_files: Vec::new(), no_env: false, env_prefix: Some(DEFAULT_ENV_PREFIX.into()) }
  }
}
impl fmt::Display for EnvError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let (lbl, m) = match self {
      Self::NotFound(p) => ("file not found", p),
      Self::PermissionDenied(m) => ("permission denied", m),
      Self::Io(m) => ("io error", m),
      Self::Config(m) => ("invalid configuration", m),
    };
    write!(f, "{lbl}: {m}")
  }
}
impl std::error::Error for EnvError {}
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvMap {
  values: BTreeMap<String, String>,
}
pub fn is_sensitive_key(key: &str) -> bool {
  #[inline]
  fn rest_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len() && hay[..needle.len()].eq_ignore_ascii_case(needle)
  }
  let b = key.as_bytes();
  let true = b.len() >= 4 else { return false };
  for i in 0..=b.len() - 4 {
    let r = &b[i + 1..];
    let matched = match b[i] | 0x20 {
      b'a' => match r[0] | 0x20 {
        b'u' => rest_ci(&r[1..], b"th"),
        b'p' => rest_ci(&r[1..], b"i_key"),
        b'c' => rest_ci(&r[1..], b"cess_key"),
        _ => false,
      },
      b'c' => rest_ci(r, b"redential"),
      b'e' => rest_ci(r, b"ncryption_key"),
      b'p' => match r[0] | 0x20 {
        b'a' => rest_ci(&r[1..], b"sswd") || rest_ci(&r[1..], b"ssword"),
        b'r' => rest_ci(&r[1..], b"ivate"),
        _ => false,
      },
      b's' => match r[0] | 0x20 {
        b'e' => rest_ci(&r[1..], b"cret"),
        b'i' => rest_ci(&r[1..], b"gning_key"),
        _ => false,
      },
      b't' => rest_ci(r, b"oken"),
      _ => false,
    };
    let false = matched else { return true };
  }
  false
}
pub(crate) fn validate_rel_path(raw: &str, field: &str) -> Result<(), EnvError> {
  let b = raw.as_bytes();
  let checks: [(bool, &str); 4] = [
    (b.contains(&0), "must not contain NUL bytes"),
    (b.contains(&b'\\'), "must not contain backslashes"),
    (raw.starts_with('/') || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'), "must be a relative path"),
    (raw.split('/').any(|s| s == ".."), "must not contain '..' components"),
  ];
  checks.into_iter().find_map(|(bad, msg)| bad.then(|| Err(EnvError::Config(format!("{field} {msg}"))))).unwrap_or(Ok(()))
}
pub fn try_resolve_env_files_with_case_sensitivity(config: &EnvConfig, process_env: &BTreeMap<String, String>, case_insensitive: bool) -> Result<Vec<String>, EnvError> {
  let prefix = match config.env_dir.as_deref().map(str::trim).filter(|r| !matches!(*r, "" | "." | "./")) {
    None => "./".into(),
    Some(raw) => {
      validate_rel_path(raw, "env_dir")?;
      let t = raw.trim_end_matches('/');
      ensure(!(t.is_empty()), || EnvError::Config("env_dir must be a relative path".into()))?;
      format!("{t}/")
    }
  };
  if !config.env_file_path.is_empty() {
    return config
      .env_file_path
      .iter()
      .map(|raw| {
        let p = raw.trim();
        ensure(!(p.is_empty()), || EnvError::Config("env_file_path must not contain empty file paths".into()))?;
        validate_rel_path(p, "env_file_path")?;
        Ok(if p.starts_with("./") || prefix == "./" { p.to_string() } else { format!("{prefix}{p}") })
      })
      .collect();
  }
  let mode = effective_mode_str_ci(config.mode.as_deref(), process_env, case_insensitive);
  crate::check_mode_name(mode).map_err(|r| EnvError::Config(format!("invalid mode {mode:?}: {r}")))?;
  Ok(vec![format!("{prefix}.env"), format!("{prefix}.env.local"), format!("{prefix}.env.{mode}"), format!("{prefix}.env.{mode}.local")])
}
pub fn try_resolve_env_files(config: &EnvConfig, process_env: &BTreeMap<String, String>) -> Result<Vec<String>, EnvError> {
  try_resolve_env_files_with_case_sensitivity(config, process_env, ENV_KEYS_CASE_INSENSITIVE)
}
pub fn load_env_from_files_with_case_sensitivity(
  reader: &dyn FileReader, process_env: &BTreeMap<String, String>, files: &[String], explicit: bool, config: &EnvConfig, case_insensitive: bool,
) -> Result<LoadedEnv, EnvError> {
  ensure(!(explicit && files.is_empty()), || EnvError::Config("env_file_path must contain at least one non-empty file path".into()))?;
  let (mut merged, mut indices, mut sources, mut diagnostics) = (Vec::<(String, String)>::new(), HashMap::<String, usize>::new(), BTreeMap::new(), Vec::new());
  for file in files {
    let content = match reader.read_to_string(file) {
      Ok(c) => c,
      Err(EnvError::NotFound(_)) if !explicit => continue,
      Err(err) => return Err(err),
    };
    let parsed = parse_dotenv_with_diagnostics(&content, Some(file));
    diagnostics.extend(parsed.diagnostics);
    for e in parsed.entries {
      let norm = env_key_norm(&e.key, case_insensitive).into_owned();
      if let Some(&idx) = indices.get(&norm) {
        if merged[idx].0 != e.key {
          sources.remove(&merged[idx].0);
          merged[idx].0 = e.key.clone();
        }
        merged[idx].1 = e.value;
      } else {
        indices.insert(norm, merged.len());
        merged.push((e.key.clone(), e.value));
      }
      sources.insert(e.key, EnvValueSource::File { file: file.clone(), line: e.line });
    }
  }
  let prefixes: Option<Vec<&str>> = (!config.env_prefix.is_empty()).then(|| config.env_prefix.iter().map(String::as_str).filter(|p| !p.is_empty()).collect());
  let keep = |k: &str| {
    prefixes.as_ref().is_none_or(|ps| ps.iter().any(|p| if case_insensitive { k.len() >= p.len() && k.is_char_boundary(p.len()) && k[..p.len()].eq_ignore_ascii_case(p) } else { k.starts_with(p) }))
  };
  let proc_norm: cordis_integrity::FxHashSet<Cow<'_, str>> = if case_insensitive { process_env.keys().map(|k| env_key_norm(k, true)).collect() } else { Default::default() };
  if case_insensitive {
    for (k, _) in &merged {
      if proc_norm.contains(env_key_norm(k, true).as_ref()) {
        sources.remove(k);
      }
    }
  }
  process_env.keys().filter(|k| keep(k)).for_each(|k| _ = sources.insert(k.clone(), EnvValueSource::ProcessEnv));
  let mut expanded = expand_env_with_case_sensitivity(&merged, process_env, case_insensitive);
  let file_keys = merged
    .into_iter()
    .map(|(k, _)| k)
    .filter(|k| {
      let overridden = if case_insensitive { proc_norm.contains(env_key_norm(k, true).as_ref()) } else { process_env.contains_key(k.as_str()) };
      keep(k) && !overridden
    })
    .collect();
  prefixes.is_some().then(|| expanded.retain(|k, _| keep(k) || (sources.remove(k), false).1));
  Ok(LoadedEnv { env: EnvMap::new(expanded), file_keys, diagnostics, sources })
}
pub fn load_env_from_files(reader: &dyn FileReader, process_env: &BTreeMap<String, String>, files: &[String], explicit: bool, config: &EnvConfig) -> Result<LoadedEnv, EnvError> {
  load_env_from_files_with_case_sensitivity(reader, process_env, files, explicit, config, ENV_KEYS_CASE_INSENSITIVE)
}
pub fn load_env_with_config_case_sensitivity(reader: &dyn FileReader, process_env: &BTreeMap<String, String>, config: &EnvConfig, case_insensitive: bool) -> Result<LoadedEnv, EnvError> {
  let files = try_resolve_env_files_with_case_sensitivity(config, process_env, case_insensitive)?;
  load_env_from_files_with_case_sensitivity(reader, process_env, &files, !config.env_file_path.is_empty(), config, case_insensitive)
}
pub fn load_env_with_config(reader: &dyn FileReader, process_env: &BTreeMap<String, String>, config: &EnvConfig) -> Result<LoadedEnv, EnvError> {
  load_env_with_config_case_sensitivity(reader, process_env, config, ENV_KEYS_CASE_INSENSITIVE)
}

mod dotenv;
pub use dotenv::{
  MAX_EXPANDED_ENTRIES, MAX_EXPANDED_VALUE_BYTES, MAX_EXPANSION_DEPTH, MAX_EXPANSION_STEPS, MAX_TOTAL_EXPANDED_BYTES, MAX_TOTAL_EXPANSION_STEPS, expand_env, expand_env_with_case_sensitivity,
  parse_dotenv, parse_dotenv_with_diagnostics,
};
#[cfg(feature = "runtime")]
mod runtime;
#[cfg(feature = "runtime")]
pub use runtime::*;

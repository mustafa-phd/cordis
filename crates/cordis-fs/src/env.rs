//! Path-confined `.env` file loader, zero-regex `.env` parser, and depth-bounded variable expansion.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};

#[cfg(not(target_arch = "wasm32"))]
use crate::{ConfineError, canonicalize_confined, has_traversal_or_abs, read_bounded_string_display};
pub use parser::{EnvParseDiagnostic, EnvParseDiagnosticKind, ParsedDotenv, ParsedEnvEntry, expand_env, parse_dotenv, parse_dotenv_with_diagnostics};

/// Default maximum `.env` file size read by [`FsFileReader`] (1 MiB).
pub const DEFAULT_MAX_ENV_FILE_BYTES: usize = 1024 * 1024;

/// Shared depth-bounded variable expansion hooks for `.env` and config interpolation.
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

pub fn push_str_capped(out: &mut String, s: &str, max_bytes: Option<usize>) -> bool {
  let Some(cap) = max_bytes else {
    out.push_str(s);
    return false;
  };
  let rem = cap.saturating_sub(out.len());
  if s.len() <= rem {
    out.push_str(s);
    out.len() >= cap
  } else {
    out.push_str(&s[..s.floor_char_boundary(rem)]);
    true
  }
}

fn match_braces(bytes: &[u8], respect_backslash: bool) -> HashMap<usize, usize> {
  let (mut braces, mut stack, mut i) = (HashMap::new(), Vec::new(), 0);
  while i < bytes.len() {
    if respect_backslash && bytes[i] == b'\\' && i + 1 < bytes.len() {
      i += 2;
      continue;
    }
    if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
      stack.push(i);
      i += 2;
      continue;
    }
    if bytes[i] == b'}'
      && let Some(open) = stack.pop()
    {
      braces.insert(open, i);
    }
    i += 1;
  }
  braces
}

pub fn expand_template(input: &str, out: &mut String, depth: usize, hooks: &mut impl ExpandHooks) -> bool {
  if depth >= hooks.max_depth() {
    hooks.on_depth_exceeded();
    return false;
  }
  let bytes = input.as_bytes();
  let len = bytes.len();
  let cap = hooks.max_bytes();
  let esc_bs = hooks.escape_backslash_dollar();
  let esc_dd = hooks.escape_double_dollar_brace();
  let unbraced = hooks.expand_unbraced();
  let braces = if bytes.contains(&b'{') && bytes.contains(&b'}') { Some(match_braces(bytes, esc_bs)) } else { None };
  let (mut i, mut lit_start) = (0, 0);

  while i < len {
    if esc_bs && bytes[i] == b'\\' && i + 1 < len && bytes[i + 1] == b'$' {
      if (lit_start < i && push_str_capped(out, &input[lit_start..i], cap)) || push_str_capped(out, "$", cap) {
        return true;
      }
      i += 2;
      lit_start = i;
      continue;
    }
    if bytes[i] != b'$' {
      i += 1;
      continue;
    }
    if esc_dd && i + 2 < len && bytes[i + 1] == b'$' && bytes[i + 2] == b'{' {
      if (lit_start < i && push_str_capped(out, &input[lit_start..i], cap)) || push_str_capped(out, "${", cap) {
        return true;
      }
      i += 3;
      lit_start = i;
      continue;
    }
    if i + 1 < len
      && bytes[i + 1] == b'{'
      && let Some(&close) = braces.as_ref().and_then(|m| m.get(&i))
    {
      if lit_start < i && push_str_capped(out, &input[lit_start..i], cap) {
        return true;
      }
      if let Some(capped) = hooks.resolve_braced(&input[i + 2..close], out, depth) {
        if capped {
          return true;
        }
        i = close + 1;
        lit_start = i;
        continue;
      }
      if push_str_capped(out, "$", cap) {
        return true;
      }
      i += 1;
      lit_start = i;
      continue;
    }
    if unbraced && i + 1 < len && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
      if lit_start < i && push_str_capped(out, &input[lit_start..i], cap) {
        return true;
      }
      let start = i + 1;
      let mut end = start + 1;
      while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
      }
      if hooks.resolve_unbraced(&input[start..end], out, depth) {
        return true;
      }
      i = end;
      lit_start = i;
      continue;
    }
    i += 1;
  }

  lit_start < len && push_str_capped(out, &input[lit_start..len], cap)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvValueSource {
  File { file: String, line: usize },
  ProcessEnv,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvConfig {
  #[serde(default)]
  pub populate: bool,
  #[serde(default)]
  pub mode: Option<String>,
  #[serde(default)]
  pub env_dir: Option<String>,
  #[serde(default)]
  pub env_file_path: Vec<String>,
  #[serde(default)]
  pub env_prefix: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvError {
  NotFound(String),
  PermissionDenied(String),
  Io(String),
  Config(String),
}

impl fmt::Display for EnvError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::NotFound(p) => write!(f, "file not found: {p}"),
      Self::PermissionDenied(m) => write!(f, "permission denied: {m}"),
      Self::Io(m) => write!(f, "io error: {m}"),
      Self::Config(m) => write!(f, "invalid configuration: {m}"),
    }
  }
}

impl std::error::Error for EnvError {}

/// Minimal file-reading abstraction so `.env` loading stays pure and WASM-compatible.
pub trait FileReader {
  fn read_to_string(&self, path: &str) -> Result<String, EnvError>;
}

/// Path-confined native filesystem [`FileReader`] rooted at `base_dir`.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub struct FsFileReader {
  base_dir: std::path::PathBuf,
}

#[cfg(not(target_arch = "wasm32"))]
impl FsFileReader {
  pub fn new(base_dir: impl Into<std::path::PathBuf>) -> Self {
    Self { base_dir: base_dir.into() }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn read_bounded_regular_file(target: &std::path::Path, display_path: &std::path::Path, max_bytes: usize) -> Result<String, EnvError> {
  use std::io::ErrorKind;

  let disp = display_path.display();
  read_bounded_string_display(target, display_path, max_bytes).map_err(|e| match e.kind() {
    ErrorKind::NotFound => EnvError::NotFound(disp.to_string()),
    ErrorKind::PermissionDenied => EnvError::PermissionDenied(format!("{disp}: {e}")),
    _ => {
      let msg = e.to_string();
      let prefix = format!("{disp}: ");
      EnvError::Io(if msg.starts_with(&prefix) { msg } else { format!("{prefix}{msg}") })
    }
  })
}

#[cfg(not(target_arch = "wasm32"))]
impl FileReader for FsFileReader {
  fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
    use std::io::ErrorKind;
    use std::path::Path;

    if path.as_bytes().contains(&0) {
      return Err(EnvError::PermissionDenied(format!("{path}: path contains NUL byte")));
    }
    let rel = Path::new(path);
    if has_traversal_or_abs(rel) {
      return Err(EnvError::PermissionDenied(format!("{path}: path escapes base directory")));
    }
    let full = self.base_dir.join(rel);
    let io = |e: std::io::Error| match e.kind() {
      ErrorKind::NotFound => EnvError::NotFound(full.display().to_string()),
      ErrorKind::PermissionDenied => EnvError::PermissionDenied(format!("{}: {e}", full.display())),
      _ => EnvError::Io(format!("{}: {e}", full.display())),
    };
    let canon_target = canonicalize_confined(&self.base_dir, &full, true).map_err(|e| match e {
      ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => io(err),
      ConfineError::Escapes => EnvError::PermissionDenied(format!("{}: path escapes base directory", full.display())),
    })?;
    read_bounded_regular_file(&canon_target, &full, DEFAULT_MAX_ENV_FILE_BYTES)
  }
}

/// Read-only frozen environment map with automatic secret redaction in `Debug`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvMap {
  values: BTreeMap<String, String>,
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
    let mut map = f.debug_map();
    for (k, v) in &self.values {
      if is_sensitive_key(k) {
        map.entry(k, &"[REDACTED]");
      } else {
        map.entry(k, v);
      }
    }
    map.finish()
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedEnv {
  pub env: EnvMap,
  pub file_keys: Vec<String>,
  #[serde(default)]
  pub diagnostics: Vec<EnvParseDiagnostic>,
  #[serde(default)]
  pub sources: BTreeMap<String, EnvValueSource>,
}

/// Returns `true` if `key` matches known sensitive-key markers and should be redacted.
pub fn is_sensitive_key(key: &str) -> bool {
  const MARKERS: &[&str] = &["SECRET", "TOKEN", "PASSWORD", "PASSWD", "PRIVATE", "CREDENTIAL", "AUTH", "API_KEY", "ACCESS_KEY", "SIGNING_KEY", "ENCRYPTION_KEY"];
  let upper = key.to_ascii_uppercase();
  MARKERS.iter().any(|m| upper.contains(m))
}

fn validate_rel_path(raw: &str, field: &str) -> Result<(), EnvError> {
  let b = raw.as_bytes();
  let msg = if b.contains(&0) {
    "must not contain NUL bytes"
  } else if b.contains(&b'\\') {
    "must not contain backslashes"
  } else if raw.starts_with('/') || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':') {
    "must be a relative path"
  } else if raw.split('/').any(|s| s == "..") {
    "must not contain '..' components"
  } else {
    return Ok(());
  };
  Err(EnvError::Config(format!("{field} {msg}")))
}

fn dir_prefix(env_dir: Option<&str>) -> Result<String, EnvError> {
  let Some(raw) = env_dir.map(str::trim) else {
    return Ok("./".into());
  };
  if raw.is_empty() || raw == "." || raw == "./" {
    return Ok("./".into());
  }
  validate_rel_path(raw, "env_dir")?;
  let trimmed = raw.trim_end_matches('/');
  if trimmed.is_empty() {
    return Err(EnvError::Config("env_dir must be a relative path".into()));
  }
  Ok(format!("{trimmed}/"))
}

/// Validates and resolves ordered `.env` candidate paths (low to high priority).
pub fn try_resolve_env_files(config: &EnvConfig, process_env: &BTreeMap<String, String>) -> Result<Vec<String>, EnvError> {
  let prefix = dir_prefix(config.env_dir.as_deref())?;
  if !config.env_file_path.is_empty() {
    return config
      .env_file_path
      .iter()
      .map(|raw| {
        let p = raw.trim();
        if p.is_empty() {
          return Err(EnvError::Config("env_file_path must not contain empty file paths".into()));
        }
        validate_rel_path(p, "env_file_path")?;
        Ok(if p.starts_with("./") || prefix == "./" { p.to_string() } else { format!("{prefix}{p}") })
      })
      .collect();
  }
  let mode = config.mode.as_deref().map(str::trim).filter(|m| !m.is_empty()).or_else(|| process_env.get("CORDIS_ENV").map(|m| m.trim()).filter(|m| !m.is_empty())).unwrap_or("development");
  let b = mode.as_bytes();
  if b.iter().any(|&c| matches!(c, 0 | b'/' | b'\\')) || b.windows(2).any(|w| w == b"..") {
    return Err(EnvError::Config(format!("invalid mode {mode:?}: must not contain '/', '\\\\', '..', or NUL bytes")));
  }
  Ok(vec![format!("{prefix}.env"), format!("{prefix}.env.local"), format!("{prefix}.env.{mode}"), format!("{prefix}.env.{mode}.local")])
}

/// Loads pre-resolved `.env` `files` in priority order, merges beneath `process_env`, and applies prefix rules.
pub fn load_env_from_files(reader: &dyn FileReader, process_env: &BTreeMap<String, String>, files: &[String], explicit: bool, config: &EnvConfig) -> Result<LoadedEnv, EnvError> {
  if explicit && files.is_empty() {
    return Err(EnvError::Config("env_file_path must contain at least one non-empty file path".into()));
  }
  let (mut merged, mut indices, mut sources, mut diagnostics) = (Vec::<(String, String)>::new(), HashMap::<String, usize>::new(), HashMap::<String, EnvValueSource>::new(), Vec::new());

  for file in files {
    match reader.read_to_string(file) {
      Ok(content) => {
        let parsed = parse_dotenv_with_diagnostics(&content, Some(file));
        diagnostics.extend(parsed.diagnostics);
        for entry in parsed.entries {
          sources.insert(entry.key.clone(), EnvValueSource::File { file: file.clone(), line: entry.line });
          if let Some(&idx) = indices.get(&entry.key) {
            merged[idx].1 = entry.value;
          } else {
            indices.insert(entry.key.clone(), merged.len());
            merged.push((entry.key, entry.value));
          }
        }
      }
      Err(EnvError::NotFound(_)) if !explicit => continue,
      Err(err) => return Err(err),
    }
  }
  for k in process_env.keys() {
    sources.insert(k.clone(), EnvValueSource::ProcessEnv);
  }
  let mut file_keys: Vec<String> = merged.iter().map(|(k, _)| k.clone()).collect();
  let mut expanded = expand_env(&merged, process_env);
  if !config.env_prefix.is_empty() {
    let prefixes: Vec<&str> = config.env_prefix.iter().map(String::as_str).filter(|p| !p.is_empty()).collect();
    let keep = |k: &str| prefixes.iter().any(|p| k.starts_with(p));
    expanded.retain(|k, _| keep(k));
    file_keys.retain(|k| keep(k));
    sources.retain(|k, _| keep(k));
  }
  Ok(LoadedEnv { env: EnvMap::new(expanded), file_keys, diagnostics, sources: sources.into_iter().collect() })
}

/// Loads `.env` files in priority order, merges beneath `process_env`, and applies prefix rules.
pub fn load_env_with_config(reader: &dyn FileReader, process_env: &BTreeMap<String, String>, config: &EnvConfig) -> Result<LoadedEnv, EnvError> {
  let explicit = !config.env_file_path.is_empty();
  let files = try_resolve_env_files(config, process_env)?;
  load_env_from_files(reader, process_env, &files, explicit, config)
}

/// Zero-regex `.env` parser with diagnostics and DoS-bounded `dotenv-expand` variable expansion.
pub mod parser {
  use std::borrow::Cow;
  use std::collections::{BTreeMap, HashMap, HashSet};
  use std::fmt;

  use serde::{Deserialize, Serialize};

  use super::{ExpandHooks, expand_template, push_str_capped};

  pub const MAX_EXPANDED_VALUE_BYTES: usize = 1024 * 1024;
  pub const MAX_EXPANSION_DEPTH: usize = 64;
  const MAX_EXPANSION_STEPS: usize = 4_096;

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub enum EnvParseDiagnosticKind {
    MissingSeparator,
    InvalidKey,
    UnclosedQuote,
  }

  impl fmt::Display for EnvParseDiagnosticKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(match self {
        Self::MissingSeparator => "missing separator",
        Self::InvalidKey => "invalid key",
        Self::UnclosedQuote => "unclosed quote",
      })
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct EnvParseDiagnostic {
    pub file: Option<String>,
    pub line: usize,
    pub kind: EnvParseDiagnosticKind,
    pub message: String,
  }

  impl fmt::Display for EnvParseDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match &self.file {
        Some(file) => write!(f, "{file}:{} ({}): {}", self.line, self.kind, self.message),
        None => write!(f, "line {} ({}): {}", self.line, self.kind, self.message),
      }
    }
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

  fn normalize_newlines(src: &str) -> Cow<'_, str> {
    if !src.as_bytes().contains(&b'\r') {
      return Cow::Borrowed(src);
    }
    Cow::Owned(src.replace("\r\n", "\n").replace('\r', "\n"))
  }

  pub fn parse_dotenv_with_diagnostics(src: &str, file: Option<&str>) -> ParsedDotenv {
    let normalized = normalize_newlines(src);
    let file_owned = file.map(str::to_string);
    let (mut entries, mut index_by_key, mut diagnostics) = (Vec::<ParsedEnvEntry>::new(), HashMap::<String, usize>::new(), Vec::new());
    let (bytes, len, mut i, mut line) = (normalized.as_bytes(), normalized.len(), 0, 1usize);
    let skip_hs = |i: &mut usize| {
      while *i < len && matches!(bytes[*i], b' ' | b'\t') {
        *i += 1;
      }
    };
    let skip_eol = |i: &mut usize| {
      while *i < len && bytes[*i] != b'\n' {
        *i += 1;
      }
    };
    let mut diag = |line: usize, kind: EnvParseDiagnosticKind, message: String| diagnostics.push(EnvParseDiagnostic { file: file_owned.clone(), line, kind, message });

    while i < len {
      while i < len && matches!(bytes[i], b' ' | b'\t' | b'\n') {
        line += usize::from(bytes[i] == b'\n');
        i += 1;
      }
      if i >= len {
        break;
      }
      if bytes[i] == b'#' {
        skip_eol(&mut i);
        continue;
      }
      let entry_line = line;
      if normalized[i..].starts_with("export") && i + 6 < len && matches!(bytes[i + 6], b' ' | b'\t') {
        i += 6;
        skip_hs(&mut i);
      }
      let key_start = i;
      while i < len && !matches!(bytes[i], b'=' | b':' | b'\n') {
        i += 1;
      }
      if i >= len || bytes[i] == b'\n' {
        diag(entry_line, EnvParseDiagnosticKind::MissingSeparator, "missing '=' or ':' separator".into());
        continue;
      }
      let key = normalized[key_start..i].trim();
      i += 1;
      if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) {
        diag(entry_line, EnvParseDiagnosticKind::InvalidKey, if key.is_empty() { "empty environment variable key".into() } else { format!("invalid environment variable key '{key}'") });
        skip_eol(&mut i);
        continue;
      }
      skip_hs(&mut i);
      let value = if i >= len || bytes[i] == b'\n' {
        String::new()
      } else if matches!(bytes[i], b'"' | b'\'' | b'`') {
        let (quote, mut val, mut closed) = (bytes[i], String::new(), false);
        i += 1;
        while i < len {
          if quote == b'"' && bytes[i] == b'\\' && i + 1 < len {
            let next = normalized[i + 1..].chars().next().unwrap();
            line += usize::from(next == '\n');
            match next {
              'n' => val.push('\n'),
              'r' => val.push('\r'),
              't' => val.push('\t'),
              '"' | '\\' => val.push(next),
              o => {
                val.push('\\');
                val.push(o);
              }
            }
            i += 1 + next.len_utf8();
          } else if bytes[i] == quote {
            (i, closed) = (i + 1, true);
            break;
          } else {
            let ch = normalized[i..].chars().next().unwrap();
            line += usize::from(ch == '\n');
            val.push(ch);
            i += ch.len_utf8();
          }
        }
        if !closed {
          diag(entry_line, EnvParseDiagnosticKind::UnclosedQuote, format!("unclosed {} quote", quote as char));
        }
        skip_eol(&mut i);
        val
      } else {
        let val_start = i;
        while i < len && !matches!(bytes[i], b'\n' | b'#') {
          i += 1;
        }
        let val = normalized[val_start..i].trim().to_string();
        skip_eol(&mut i);
        val
      };
      if let Some(&idx) = index_by_key.get(key) {
        (entries[idx].value, entries[idx].line) = (value, entry_line);
      } else {
        index_by_key.insert(key.to_string(), entries.len());
        entries.push(ParsedEnvEntry { key: key.to_string(), value, line: entry_line });
      }
    }
    ParsedDotenv { entries, diagnostics }
  }

  /// Parses `.env` text into declaration-ordered `(key, value)` pairs.
  pub fn parse_dotenv(src: &str) -> Vec<(String, String)> {
    parse_dotenv_with_diagnostics(src, None).entries.into_iter().map(|e| (e.key, e.value)).collect()
  }

  struct ExpandCtx<'a> {
    process_env: &'a BTreeMap<String, String>,
    raw: HashMap<&'a str, &'a str>,
    memo: HashMap<&'a str, String>,
    active: HashSet<&'a str>,
    remaining_steps: usize,
  }

  struct EnvExpandDriver<'a, 'b> {
    ctx: &'b mut ExpandCtx<'a>,
    tainted: &'b mut bool,
  }

  /// Expands variable references in `parsed` against `process_env` and earlier entries.
  pub fn expand_env(parsed: &[(String, String)], process_env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let raw: HashMap<&str, &str> = parsed.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let mut ctx = ExpandCtx { process_env, raw, memo: HashMap::with_capacity(parsed.len()), active: HashSet::new(), remaining_steps: MAX_EXPANSION_STEPS };

    for (key, _) in parsed {
      let k = key.as_str();
      if process_env.get(k).is_some_and(|v| !v.is_empty()) || ctx.memo.contains_key(k) {
        continue;
      }
      let val = ctx.raw[k];
      ctx.remaining_steps = MAX_EXPANSION_STEPS;
      ctx.active.insert(k);
      let mut out = String::with_capacity(val.len().min(MAX_EXPANDED_VALUE_BYTES));
      let mut tainted = false;
      let mut driver = EnvExpandDriver { ctx: &mut ctx, tainted: &mut tainted };
      expand_template(val, &mut out, 0, &mut driver);
      ctx.active.remove(k);
      ctx.memo.insert(k, out);
    }

    let mut env = process_env.clone();
    for (k, v) in ctx.memo {
      if !process_env.contains_key(k) {
        env.insert(k.to_string(), v);
      }
    }
    env
  }

  impl ExpandHooks for EnvExpandDriver<'_, '_> {
    fn max_depth(&self) -> usize {
      MAX_EXPANSION_DEPTH
    }
    fn max_bytes(&self) -> Option<usize> {
      Some(MAX_EXPANDED_VALUE_BYTES)
    }
    fn escape_backslash_dollar(&self) -> bool {
      true
    }
    fn expand_unbraced(&self) -> bool {
      true
    }
    fn on_depth_exceeded(&mut self) {
      *self.tainted = true;
    }
    fn resolve_braced(&mut self, expr: &str, out: &mut String, depth: usize) -> Option<bool> {
      let bytes = expr.as_bytes();
      let op = bytes.iter().enumerate().find_map(|(idx, &b)| match b {
        b':' if bytes.get(idx + 1) == Some(&b'-') => Some((idx, ":-")),
        b':' if bytes.get(idx + 1) == Some(&b'+') => Some((idx, ":+")),
        b'-' => Some((idx, "-")),
        b'+' => Some((idx, "+")),
        _ => None,
      });
      let capped = if let Some((pos, op)) = op {
        let fallback = &expr[pos + op.len()..];
        let use_fallback = match lookup_var(&expr[..pos], self.ctx, self.tainted, depth) {
          Some(v) => match op {
            ":-" if !v.is_empty() => return Some(push_str_capped(out, &v, Some(MAX_EXPANDED_VALUE_BYTES))),
            "-" => return Some(push_str_capped(out, &v, Some(MAX_EXPANDED_VALUE_BYTES))),
            ":+" => !v.is_empty(),
            ":-" | "+" => true,
            _ => false,
          },
          None => matches!(op, ":-" | "-"),
        };
        use_fallback && expand_template(fallback, out, depth + 1, self)
      } else if let Some(val) = lookup_var(expr, self.ctx, self.tainted, depth) {
        push_str_capped(out, &val, Some(MAX_EXPANDED_VALUE_BYTES))
      } else {
        false
      };
      Some(capped)
    }
    fn resolve_unbraced(&mut self, name: &str, out: &mut String, depth: usize) -> bool {
      lookup_var(name, self.ctx, self.tainted, depth).is_some_and(|val| push_str_capped(out, &val, Some(MAX_EXPANDED_VALUE_BYTES)))
    }
  }

  fn lookup_var<'a>(name: &str, ctx: &mut ExpandCtx<'a>, tainted: &mut bool, depth: usize) -> Option<Cow<'a, str>> {
    if let Some(val) = ctx.memo.get(name) {
      return Some(Cow::Owned(val.clone()));
    }
    if ctx.active.contains(name) {
      *tainted = true;
      return Some(Cow::Borrowed(""));
    }
    if let Some(val) = ctx.process_env.get(name) {
      return Some(Cow::Borrowed(val.as_str()));
    }
    let (&key_ref, &raw) = ctx.raw.get_key_value(name)?;
    if depth + 1 >= MAX_EXPANSION_DEPTH || ctx.remaining_steps == 0 {
      *tainted = true;
      return Some(Cow::Borrowed(""));
    }
    ctx.remaining_steps -= 1;
    ctx.active.insert(key_ref);
    let mut out = String::with_capacity(raw.len().min(MAX_EXPANDED_VALUE_BYTES));
    let mut child_tainted = false;
    let mut driver = EnvExpandDriver { ctx, tainted: &mut child_tainted };
    expand_template(raw, &mut out, depth + 1, &mut driver);
    ctx.active.remove(key_ref);
    if child_tainted {
      *tainted = true;
    } else {
      ctx.memo.insert(key_ref, out.clone());
    }
    Some(Cow::Owned(out))
  }
}

pub const DEFAULT_ENV_PREFIX: &str = "CORDIS";

fn default_env_prefix() -> Option<String> {
  Some(DEFAULT_ENV_PREFIX.into())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvLoadOptions {
  pub mode: Option<String>,
  #[serde(default)]
  pub env_files: Vec<String>,
  #[serde(default)]
  pub no_env: bool,
  #[serde(default = "default_env_prefix")]
  pub env_prefix: Option<String>,
}

impl Default for EnvLoadOptions {
  fn default() -> Self {
    Self { mode: None, env_files: Vec::new(), no_env: false, env_prefix: default_env_prefix() }
  }
}

/// Shared `.env` cascade loader for CLI commands (`check`, `doctor`, `config`, `run`, `dev`, `build`).
pub mod loader {
  #[cfg(not(target_arch = "wasm32"))]
  use std::collections::BTreeMap;

  #[cfg(not(target_arch = "wasm32"))]
  use super::{EnvConfig, EnvError, EnvLoadOptions, EnvMap, EnvValueSource, FileReader, load_env_from_files, try_resolve_env_files};
  use super::{EnvParseDiagnostic, LoadedEnv};

  #[derive(Debug, Clone, PartialEq)]
  pub struct CliEnvResult {
    pub loaded: LoadedEnv,
    pub disabled: bool,
    pub mode: String,
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn resolve_effective_mode(opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> String {
    opts.mode.as_deref().map(str::trim).filter(|m| !m.is_empty()).or_else(|| penv.get("CORDIS_ENV").map(|m| m.trim()).filter(|m| !m.is_empty())).unwrap_or("development").to_string()
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn build_env_config(opts: &EnvLoadOptions) -> EnvConfig {
    EnvConfig { mode: opts.mode.clone(), env_file_path: opts.env_files.clone(), ..EnvConfig::default() }
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn resolve_cli_env_files(opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> Result<Vec<String>, EnvError> {
    if opts.env_files.is_empty() {
      return try_resolve_env_files(&build_env_config(opts), penv);
    }
    let mut out = Vec::with_capacity(opts.env_files.len());
    for raw in &opts.env_files {
      if raw.as_bytes().contains(&0) {
        return Err(EnvError::Config("env_file_path must not contain NUL bytes".into()));
      }
      let t = raw.trim();
      if t.is_empty() {
        return Err(EnvError::Config("env_file_path must not contain empty file paths".into()));
      }
      out.push(t.to_string());
    }
    Ok(out)
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn load_cli_env_with_reader(reader: &dyn FileReader, penv: &BTreeMap<String, String>, opts: &EnvLoadOptions) -> Result<CliEnvResult, EnvError> {
    let mode = resolve_effective_mode(opts, penv);
    if opts.no_env {
      let sources = penv.keys().map(|k| (k.clone(), EnvValueSource::ProcessEnv)).collect();
      let loaded = LoadedEnv { env: EnvMap::new(penv.clone()), file_keys: Vec::new(), diagnostics: Vec::new(), sources };
      return Ok(CliEnvResult { loaded, disabled: true, mode });
    }
    let explicit = !opts.env_files.is_empty();
    let files = resolve_cli_env_files(opts, penv)?;
    let cfg = build_env_config(opts);
    let loaded = load_env_from_files(reader, penv, &files, explicit, &cfg)?;
    Ok(CliEnvResult { loaded, disabled: false, mode })
  }

  #[cfg(not(target_arch = "wasm32"))]
  struct ExplicitCliEnvReader {
    base_dir: std::path::PathBuf,
    max_bytes: usize,
  }
  #[cfg(not(target_arch = "wasm32"))]
  impl FileReader for ExplicitCliEnvReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
      if path.as_bytes().contains(&0) {
        return Err(EnvError::Config(format!("{path}: path contains NUL byte")));
      }
      let full = crate::resolve_relative_path(&self.base_dir, path);
      super::read_bounded_regular_file(&full, &full, self.max_bytes)
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn resolve_env_base_dir(config_path: &str) -> std::path::PathBuf {
    crate::non_empty_parent(std::path::Path::new(config_path)).map_or_else(|| std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")), std::path::Path::to_path_buf)
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn load_cli_env_for_config(config_path: &str, opts: &EnvLoadOptions) -> Result<CliEnvResult, EnvError> {
    load_cli_env_for_config_with_process_env(config_path, opts, &std::env::vars().collect())
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn load_cli_env_for_config_with_process_env(config_path: &str, opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> Result<CliEnvResult, EnvError> {
    let base_dir = resolve_env_base_dir(config_path);
    if !opts.env_files.is_empty() {
      let reader = ExplicitCliEnvReader { base_dir, max_bytes: super::DEFAULT_MAX_ENV_FILE_BYTES };
      load_cli_env_with_reader(&reader, penv, opts)
    } else {
      load_cli_env_with_reader(&super::FsFileReader::new(base_dir), penv, opts)
    }
  }

  const DANGEROUS_ENV_PREFIXES: &[&str] = &["LD_", "DYLD_", "RUSTC", "RUSTDOC", "CARGO_BUILD_", "CARGO_TARGET_", "CARGO_ENV_", "CARGO_REGISTRIES_", "CARGO_HTTP_", "CARGO_NET_"];
  const DANGEROUS_ENV_EXACT: &[&str] = &[
    "PATH", "IFS", "ENV", "BASH_ENV", "ZDOTDIR", "GCONV_PATH", "LOCPATH", "HOSTALIASES", "RESOLV_HOST_CONF", "TMPDIR", "WASI_SDK_PATH", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_HOME",
    "PYTHONPATH", "PYTHONSTARTUP", "PYTHONUSERBASE", "NODE_OPTIONS", "NODE_PATH", "GOFLAGS", "GOENV", "GOPATH", "GOCACHE", "CC", "CXX",
  ];

  fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
  }

  /// Returns `true` if `key` is an invalid or security-sensitive environment variable name.
  pub fn is_dangerous_env_key(key: &str) -> bool {
    if key.bytes().any(|b| b == b'=' || b == 0) {
      return true;
    }
    let trimmed = key.trim();
    if trimmed.is_empty() {
      return true;
    }
    DANGEROUS_ENV_PREFIXES.iter().any(|p| starts_with_ignore_ascii_case(trimmed, p)) || DANGEROUS_ENV_EXACT.iter().any(|e| trimmed.eq_ignore_ascii_case(e))
  }

  pub fn extra_env_pairs(loaded: &LoadedEnv) -> Vec<(String, String)> {
    loaded
      .file_keys
      .iter()
      .filter_map(|k| {
        if is_dangerous_env_key(k) {
          eprintln!("cordis warning: ignoring dangerous .env key `{k}`");
          return None;
        }
        loaded.env.get(k).map(|v| (k.clone(), v.to_string()))
      })
      .collect()
  }

  pub fn format_env_parse_warning(d: &EnvParseDiagnostic) -> String {
    let loc = d.file.as_deref().map_or_else(|| format!("at line {}", d.line), |f| format!("in {f}:{}", d.line));
    format!("cordis warning: .env parse issue {loc} ({}): {}", d.kind, d.message)
  }

  pub fn report_env_parse_warnings(diagnostics: &[EnvParseDiagnostic]) {
    for d in diagnostics {
      eprintln!("{}", format_env_parse_warning(d));
    }
  }
}

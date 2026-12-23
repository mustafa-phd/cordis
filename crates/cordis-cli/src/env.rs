//! Environment file loader for Cordis (`.env` cascade, variable expansion),
//! CLI `.env` cascade integration, bounded file I/O, and shared path-confinement utilities.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};

pub use parser::{EnvParseDiagnostic, EnvParseDiagnosticKind, ParsedEnvEntry, expand_env, parse_dotenv, parse_dotenv_with_diagnostics};

/// Default maximum `.env` file size read by [`FsFileReader`] (1 MiB).
pub const DEFAULT_MAX_ENV_FILE_BYTES: usize = 1024 * 1024;

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub(crate) enum ConfineError {
  BaseIo(std::io::Error),
  TargetIo(std::io::Error),
  Escapes,
}

/// Returns `true` if `path` is absolute or contains parent/root/prefix traversal components.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn has_traversal_or_abs(path: &std::path::Path) -> bool {
  use std::path::Component;
  path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
}

/// Canonicalizes `target` and verifies it stays confined within an already-canonicalized `canon_base`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn canonicalize_under_canon_root(canon_base: &std::path::Path, target: &std::path::Path, allow_equal: bool) -> Result<std::path::PathBuf, ConfineError> {
  let canon_target = std::fs::canonicalize(target).map_err(ConfineError::TargetIo)?;
  if !canon_target.starts_with(canon_base) || (!allow_equal && canon_target == canon_base) {
    return Err(ConfineError::Escapes);
  }
  Ok(canon_target)
}

/// Canonicalizes both `base` and `target` and verifies `target` stays confined within `base`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn canonicalize_confined(base: &std::path::Path, target: &std::path::Path, allow_equal: bool) -> Result<std::path::PathBuf, ConfineError> {
  let canon_base = std::fs::canonicalize(base).map_err(ConfineError::BaseIo)?;
  canonicalize_under_canon_root(&canon_base, target, allow_equal)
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
fn read_bounded_regular_file(target: &std::path::Path, display_path: &std::path::Path, max_bytes: usize) -> Result<String, EnvError> {
  use std::io::ErrorKind;

  let disp = display_path.display();
  crate::env::io::read_bounded_string_display(target, display_path, max_bytes).map_err(|e| match e.kind() {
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

/// Loads pre-resolved `.env` `files` in priority order, merges beneath `process_env`,
/// and applies prefix rules.
pub fn load_env_from_files(reader: &dyn FileReader, process_env: &BTreeMap<String, String>, files: &[String], explicit: bool, config: &EnvConfig) -> Result<LoadedEnv, EnvError> {
  if explicit && files.is_empty() {
    return Err(EnvError::Config("env_file_path must contain at least one non-empty file path".into()));
  }

  let mut merged: Vec<(String, String)> = Vec::new();
  let mut indices: HashMap<String, usize> = HashMap::new();
  let mut sources: HashMap<String, EnvValueSource> = HashMap::new();
  let mut diagnostics = Vec::new();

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

  /// Maximum byte length of a single expanded variable value (1 MiB).
  pub const MAX_EXPANDED_VALUE_BYTES: usize = 1024 * 1024;
  /// Maximum recursion depth for nested fallbacks and variable reference chains.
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

  /// Parses `.env` text into ordered entries with 1-based line numbers and syntax diagnostics.
  pub fn parse_dotenv_with_diagnostics(src: &str, file: Option<&str>) -> ParsedDotenv {
    let normalized = normalize_newlines(src);
    let file_owned = file.map(str::to_string);
    let (mut entries, mut index_by_key, mut diagnostics) = (Vec::<ParsedEnvEntry>::new(), HashMap::<String, usize>::new(), Vec::new());
    let (bytes, len) = (normalized.as_bytes(), normalized.len());
    let (mut i, mut line) = (0, 1usize);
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
    let mut diag = |line: usize, kind: EnvParseDiagnosticKind, message: String| {
      diagnostics.push(EnvParseDiagnostic { file: file_owned.clone(), line, kind, message });
    };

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
        let msg = if key.is_empty() { "empty environment variable key".into() } else { format!("invalid environment variable key '{key}'") };
        diag(entry_line, EnvParseDiagnosticKind::InvalidKey, msg);
        skip_eol(&mut i);
        continue;
      }

      skip_hs(&mut i);
      let value = if i >= len || bytes[i] == b'\n' {
        String::new()
      } else if matches!(bytes[i], b'"' | b'\'' | b'`') {
        let quote = bytes[i];
        i += 1;
        let (mut val, mut closed) = (String::new(), false);
        while i < len {
          if quote == b'"' && bytes[i] == b'\\' && i + 1 < len {
            let next = normalized[i + 1..].chars().next().unwrap();
            line += usize::from(next == '\n');
            match next {
              'n' => val.push('\n'),
              'r' => val.push('\r'),
              't' => val.push('\t'),
              '"' | '\\' => val.push(next),
              other => {
                val.push('\\');
                val.push(other);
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
      expand_into(val, &mut out, &mut ctx, &mut tainted, 0);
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

  fn push_capped(out: &mut String, s: &str) -> bool {
    let rem = MAX_EXPANDED_VALUE_BYTES.saturating_sub(out.len());
    if s.len() <= rem {
      out.push_str(s);
      out.len() >= MAX_EXPANDED_VALUE_BYTES
    } else {
      out.push_str(&s[..s.floor_char_boundary(rem)]);
      true
    }
  }

  fn find_matching_brace(bytes: &[u8], start_after_open: usize, last_close: usize) -> Option<usize> {
    if start_after_open > last_close {
      return None;
    }
    let (mut i, mut nest) = (start_after_open, 1usize);
    while i <= last_close {
      if bytes[i] == b'\\' && i + 1 < bytes.len() {
        i += 2;
        continue;
      }
      if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
        nest += 1;
        i += 2;
        continue;
      }
      if bytes[i] == b'}' {
        nest -= 1;
        if nest == 0 {
          return Some(i);
        }
      }
      i += 1;
    }
    None
  }

  fn expand_into(input: &str, out: &mut String, ctx: &mut ExpandCtx<'_>, tainted: &mut bool, depth: usize) -> bool {
    if depth >= MAX_EXPANSION_DEPTH {
      *tainted = true;
      return false;
    }
    let bytes = input.as_bytes();
    let len = bytes.len();
    let last_close = bytes.iter().rposition(|&b| b == b'}');
    let (mut i, mut lit_start) = (0, 0);

    while i < len {
      if bytes[i] == b'\\' && i + 1 < len && bytes[i + 1] == b'$' {
        if (lit_start < i && push_capped(out, &input[lit_start..i])) || push_capped(out, "$") {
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
      if i + 1 < len
        && bytes[i + 1] == b'{'
        && let Some(lc) = last_close
        && let Some(close) = find_matching_brace(bytes, i + 2, lc)
      {
        if lit_start < i && push_capped(out, &input[lit_start..i]) {
          return true;
        }
        if resolve_braced(&input[i + 2..close], out, ctx, tainted, depth) {
          return true;
        }
        i = close + 1;
        lit_start = i;
        continue;
      }
      if i + 1 < len && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
        if lit_start < i && push_capped(out, &input[lit_start..i]) {
          return true;
        }
        let start = i + 1;
        let mut end = start + 1;
        while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
          end += 1;
        }
        if let Some(val) = lookup_var(&input[start..end], ctx, tainted, depth)
          && push_capped(out, &val)
        {
          return true;
        }
        i = end;
        lit_start = i;
        continue;
      }
      i += 1;
    }

    lit_start < len && push_capped(out, &input[lit_start..len])
  }

  fn resolve_braced(expr: &str, out: &mut String, ctx: &mut ExpandCtx<'_>, tainted: &mut bool, depth: usize) -> bool {
    let bytes = expr.as_bytes();
    let op = bytes.iter().enumerate().find_map(|(idx, &b)| match b {
      b':' if bytes.get(idx + 1) == Some(&b'-') => Some((idx, ":-")),
      b':' if bytes.get(idx + 1) == Some(&b'+') => Some((idx, ":+")),
      b'-' => Some((idx, "-")),
      b'+' => Some((idx, "+")),
      _ => None,
    });

    if let Some((pos, op)) = op {
      let fallback = &expr[pos + op.len()..];
      let use_fallback = match lookup_var(&expr[..pos], ctx, tainted, depth) {
        Some(v) => match op {
          ":-" if !v.is_empty() => return push_capped(out, &v),
          "-" => return push_capped(out, &v),
          ":+" => !v.is_empty(),
          ":-" | "+" => true,
          _ => false,
        },
        None => matches!(op, ":-" | "-"),
      };
      use_fallback && expand_into(fallback, out, ctx, tainted, depth + 1)
    } else if let Some(val) = lookup_var(expr, ctx, tainted, depth) {
      push_capped(out, &val)
    } else {
      false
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
    expand_into(raw, &mut out, ctx, &mut child_tainted, depth + 1);
    ctx.active.remove(key_ref);
    if child_tainted {
      *tainted = true;
    } else {
      ctx.memo.insert(key_ref, out.clone());
    }
    Some(Cow::Owned(out))
  }
}

/// Shared `.env` cascade loader for CLI commands (`check`, `doctor`, `config`, `run`, `dev`, `build`).
#[cfg(feature = "runtime")]
pub mod loader {
  #[cfg(not(target_arch = "wasm32"))]
  use std::cell::RefCell;
  #[cfg(not(target_arch = "wasm32"))]
  use std::collections::BTreeMap;

  #[cfg(not(target_arch = "wasm32"))]
  use super::{EnvConfig, EnvError, EnvMap, EnvValueSource, FileReader, load_env_from_files, try_resolve_env_files};
  use super::{EnvParseDiagnostic, LoadedEnv};
  #[cfg(not(target_arch = "wasm32"))]
  use crate::config::EnvLoadOptions;

  #[derive(Debug, Clone, PartialEq)]
  pub struct CliEnvResult {
    pub loaded: LoadedEnv,
    pub disabled: bool,
    pub mode: String,
    pub loaded_files: Vec<String>,
  }

  #[cfg(not(target_arch = "wasm32"))]
  struct TrackingReader<'a> {
    inner: &'a dyn FileReader,
    files: RefCell<Vec<String>>,
  }
  #[cfg(not(target_arch = "wasm32"))]
  impl FileReader for TrackingReader<'_> {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
      let content = self.inner.read_to_string(path)?;
      self.files.borrow_mut().push(path.to_string());
      Ok(content)
    }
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
      return Ok(CliEnvResult { loaded, disabled: true, mode, loaded_files: Vec::new() });
    }
    let explicit = !opts.env_files.is_empty();
    let files = resolve_cli_env_files(opts, penv)?;
    let cfg = build_env_config(opts);
    let tracker = TrackingReader { inner: reader, files: RefCell::new(Vec::new()) };
    let loaded = load_env_from_files(&tracker, penv, &files, explicit, &cfg)?;
    Ok(CliEnvResult { loaded, disabled: false, mode, loaded_files: tracker.files.into_inner() })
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
      let p = std::path::Path::new(path);
      let full = if p.is_absolute() { p.to_path_buf() } else { self.base_dir.join(p) };
      super::read_bounded_regular_file(&full, &full, self.max_bytes)
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn resolve_env_base_dir(config_path: &str) -> std::path::PathBuf {
    std::path::Path::new(config_path)
      .parent()
      .filter(|p| !p.as_os_str().is_empty())
      .map_or_else(|| std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")), std::path::Path::to_path_buf)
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

/// Bounded regular-file I/O helpers enforcing regular-file checks before and after
/// open (preventing FIFO hangs and directory reads) and explicit per-class byte caps.
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub mod io {
  use std::io::{self, ErrorKind, Read};
  use std::path::Path;

  /// Maximum size for YAML config files, overlays, and `Cargo.toml` manifests (4 MiB).
  pub const MAX_CONFIG_FILE_BYTES: usize = 4 * 1024 * 1024;
  /// Maximum size for WASM plugin manifests (1 MiB).
  pub const MAX_MANIFEST_FILE_BYTES: usize = 1024 * 1024;
  /// Maximum size for ML-DSA-65 secret key files (64 KiB).
  pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;
  /// Maximum size for detached signature envelopes and ledger checkpoints (256 KiB).
  pub const MAX_SIGNATURE_FILE_BYTES: usize = 256 * 1024;
  /// Maximum size for persisted integrity ledgers (16 MiB).
  pub const MAX_LEDGER_FILE_BYTES: usize = 16 * 1024 * 1024;
  /// Maximum size for compiled WASM component binaries (64 MiB).
  pub const MAX_WASM_FILE_BYTES: usize = 64 * 1024 * 1024;

  fn ensure_regular_file(meta: &std::fs::Metadata, display_path: &Path) -> io::Result<()> {
    if meta.is_file() { Ok(()) } else { Err(io::Error::new(ErrorKind::InvalidInput, format!("{}: not a regular file", display_path.display()))) }
  }

  fn ensure_within_limit(len: usize, max_bytes: usize, display_path: &Path) -> io::Result<()> {
    if len <= max_bytes { Ok(()) } else { Err(io::Error::new(ErrorKind::InvalidData, format!("{}: file exceeds maximum allowed size of {max_bytes} bytes", display_path.display()))) }
  }

  /// Reads at most `max_bytes` from a regular file at `target`, formatting diagnostics with `display_path`.
  pub fn read_bounded_bytes_display(target: &Path, display_path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    // Check metadata before open to avoid blocking on FIFOs.
    ensure_regular_file(&std::fs::metadata(target)?, display_path)?;
    let file = std::fs::File::open(target)?;
    ensure_regular_file(&file.metadata()?, display_path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1) as u64).read_to_end(&mut buf)?;
    ensure_within_limit(buf.len(), max_bytes, display_path)?;
    Ok(buf)
  }

  /// Reads at most `max_bytes` from a regular file at `path`.
  #[cfg(feature = "runtime")]
  pub fn read_bounded_bytes(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    read_bounded_bytes_display(path, path, max_bytes)
  }

  /// Reads a UTF-8 regular file of at most `max_bytes` at `target`, formatting diagnostics with `display_path`.
  pub fn read_bounded_string_display(target: &Path, display_path: &Path, max_bytes: usize) -> io::Result<String> {
    let buf = read_bounded_bytes_display(target, display_path, max_bytes)?;
    String::from_utf8(buf).map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("{}: {e}", display_path.display())))
  }

  /// Reads a UTF-8 regular file of at most `max_bytes` at `path`.
  #[cfg(feature = "runtime")]
  pub fn read_bounded_string(path: &Path, max_bytes: usize) -> io::Result<String> {
    read_bounded_string_display(path, path, max_bytes)
  }

  /// Atomically opens and reads at most `max_bytes` from a regular file at `path`
  /// without following symlinks in any path component.
  #[cfg(feature = "runtime")]
  #[cfg(feature = "builder")]
  pub fn read_bounded_bytes_nofollow(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let file = cordis_fs::open_file_nofollow(path, cordis_fs::SafeOpenOptions::read_only())?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1) as u64).read_to_end(&mut buf)?;
    ensure_within_limit(buf.len(), max_bytes, path)?;
    Ok(buf)
  }

  /// Atomically opens and reads a UTF-8 regular file of at most `max_bytes` at `path`
  /// without following symlinks in any path component.
  #[cfg(feature = "runtime")]
  #[cfg(feature = "builder")]
  pub fn read_bounded_string_nofollow(path: &Path, max_bytes: usize) -> io::Result<String> {
    let buf = read_bounded_bytes_nofollow(path, max_bytes)?;
    String::from_utf8(buf).map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("{}: {e}", path.display())))
  }

  /// Asynchronously reads at most `max_bytes` from a regular file at `path`.
  #[cfg(feature = "runtime")]
  pub async fn read_bounded_bytes_async(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;

    ensure_regular_file(&tokio::fs::metadata(path).await?, path)?;
    let file = tokio::fs::File::open(path).await?;
    ensure_regular_file(&file.metadata().await?, path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1) as u64).read_to_end(&mut buf).await?;
    ensure_within_limit(buf.len(), max_bytes, path)?;
    Ok(buf)
  }

  /// Asynchronously reads a UTF-8 regular file of at most `max_bytes` at `path`.
  #[cfg(feature = "runtime")]
  pub async fn read_bounded_string_async(path: &Path, max_bytes: usize) -> io::Result<String> {
    let buf = read_bounded_bytes_async(path, max_bytes).await?;
    String::from_utf8(buf).map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("{}: {e}", path.display())))
  }

  #[cfg(feature = "runtime")]
  pub(crate) fn ensure_parent(p: &Path) -> Result<(), String> {
    if let Some(d) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
      std::fs::create_dir_all(d).map_err(|e| format!("create dir: {e}"))?;
    }
    Ok(())
  }

  #[cfg(feature = "runtime")]
  fn random_temp_sibling(p: &Path) -> Result<std::path::PathBuf, String> {
    let mut r = [0u8; 16];
    getrandom::fill(&mut r).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let hex = cordis_integrity::codec::encode_hex_lower(&r);
    let name = format!(".{}.tmp.{hex}", p.file_name().and_then(|n| n.to_str()).unwrap_or("key"));
    Ok(p.parent().filter(|d| !d.as_os_str().is_empty()).map_or_else(|| std::path::PathBuf::from(&name), |d| d.join(&name)))
  }

  #[cfg(feature = "runtime")]
  fn create_and_write_file(p: &Path, b: &[u8], mode: u32, lbl: &str) -> Result<(), String> {
    use std::io::Write;

    let parent = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let canon_parent = std::fs::canonicalize(parent).map_err(|e| format!("create {lbl}: {e}"))?;
    let name = p.file_name().ok_or_else(|| format!("create {lbl}: path {} has no file name", p.display()))?;
    let mut f = cordis_fs::open_file_nofollow_in(&canon_parent, Path::new(name), cordis_fs::SafeOpenOptions::write_create_new().with_mode(mode)).map_err(|e| format!("create {lbl}: {e}"))?;
    if let Err(e) = f.write_all(b).and_then(|()| f.flush()).and_then(|()| f.sync_all()) {
      drop(f);
      let _ = std::fs::remove_file(p);
      return Err(format!("write {lbl}: {e}"));
    }
    Ok(())
  }

  /// Writes a file atomically via a unique sibling temporary file with strict permissions,
  /// rejecting symlink or directory destinations both with and without `force`.
  #[cfg(feature = "runtime")]
  pub(crate) fn write_file_atomic_with_mode(p: &Path, b: &[u8], mode: u32, lbl: &str, force: bool) -> Result<(), String> {
    ensure_parent(p)?;
    match std::fs::symlink_metadata(p) {
      Ok(m) if m.file_type().is_symlink() => return Err(format!("refusing to overwrite symlink {lbl} {}", p.display())),
      Ok(m) if m.is_dir() => return Err(format!("refusing to overwrite directory {lbl} {}", p.display())),
      Ok(_) if !force => return Err(format!("refusing to overwrite existing {lbl} {} without --force", p.display())),
      Ok(_) => {}
      Err(e) if e.kind() == ErrorKind::NotFound => {}
      Err(e) => return Err(format!("inspect {lbl}: {e}")),
    }
    let tmp = random_temp_sibling(p)?;
    create_and_write_file(&tmp, b, mode, "temp key")?;
    std::fs::rename(&tmp, p).map_err(|e| {
      let _ = std::fs::remove_file(&tmp);
      format!("replace {lbl}: {e}")
    })
  }

  /// Writes a file atomically via a unique sibling temporary file and rename,
  /// refusing symlink or directory destinations.
  #[cfg(feature = "runtime")]
  pub(crate) fn write_file_atomic(p: &Path, b: &[u8], lbl: &str) -> Result<(), String> {
    write_file_atomic_with_mode(p, b, 0o644, lbl, true)
  }
}

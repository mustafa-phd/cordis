//! Path-confined `.env` file loader, zero-regex `.env` parser, and depth-bounded variable expansion.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};

#[cfg(not(target_arch = "wasm32"))]
use crate::{CapDir, has_traversal_or_abs, is_symlink_io_error, open_dir_leaf_nofollow, read_bounded_string_display, read_bounded_string_in_dir};
pub use parser::{EnvParseDiagnostic, EnvParseDiagnosticKind, ParsedDotenv, ParsedEnvEntry, expand_env, parse_dotenv, parse_dotenv_with_diagnostics};

/// Default maximum `.env` file size read by [`FsFileReader`] (1 MiB).
pub const DEFAULT_MAX_ENV_FILE_BYTES: usize = 1024 * 1024;
pub const DEFAULT_ENV_PREFIX: &str = "CORDIS";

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

fn find_matching_brace(bytes: &[u8], open: usize, respect_backslash: bool) -> Option<usize> {
  let (mut depth, mut i) = (1usize, open + 2);
  while i < bytes.len() {
    match bytes[i] {
      b'\\' if respect_backslash && i + 1 < bytes.len() => i += 2,
      b'$' if bytes.get(i + 1) == Some(&b'{') => {
        depth += 1;
        i += 2;
      }
      b'}' => {
        depth -= 1;
        if depth == 0 {
          return Some(i);
        }
        i += 1;
      }
      _ => i += 1,
    }
  }
  None
}

fn build_brace_matches(bytes: &[u8], start: usize, respect_backslash: bool) -> HashMap<usize, usize> {
  let mut stack: Vec<usize> = Vec::new();
  let mut matches = HashMap::new();
  let mut j = start;
  while j < bytes.len() {
    match bytes[j] {
      b'\\' if respect_backslash && j + 1 < bytes.len() => j += 2,
      b'$' if bytes.get(j + 1) == Some(&b'{') => {
        stack.push(j);
        j += 2;
      }
      b'}' => {
        if let Some(open) = stack.pop() {
          matches.insert(open, j);
        }
        j += 1;
      }
      _ => j += 1,
    }
  }
  matches
}

pub fn expand_template(input: &str, out: &mut String, depth: usize, hooks: &mut impl ExpandHooks) -> bool {
  if depth >= hooks.max_depth() {
    hooks.on_depth_exceeded();
    return false;
  }
  let (bytes, len, cap) = (input.as_bytes(), input.len(), hooks.max_bytes());
  let (esc_bs, esc_dd, unbraced) = (hooks.escape_backslash_dollar(), hooks.escape_double_dollar_brace(), hooks.expand_unbraced());
  let has_close = bytes.contains(&b'}');
  let mut brace_matches: Option<HashMap<usize, usize>> = None;
  let (mut i, mut lit_start) = (0, 0);
  let flush = |out: &mut String, from: usize, to: usize| from < to && push_str_capped(out, &input[from..to], cap);

  while i < len {
    if esc_bs && bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'$') {
      if flush(out, lit_start, i) || push_str_capped(out, "$", cap) {
        return true;
      }
      (i, lit_start) = (i + 2, i + 2);
    } else if bytes[i] != b'$' {
      i += 1;
    } else if esc_dd && bytes.get(i + 1..i + 3) == Some(b"${".as_slice()) {
      if flush(out, lit_start, i) || push_str_capped(out, "${", cap) {
        return true;
      }
      (i, lit_start) = (i + 3, i + 3);
    } else if has_close && bytes.get(i + 1) == Some(&b'{') {
      let close = match &brace_matches {
        Some(map) => map.get(&i).copied(),
        None => match find_matching_brace(bytes, i, esc_bs) {
          Some(c) => Some(c),
          None => {
            brace_matches = Some(build_brace_matches(bytes, i, esc_bs));
            None
          }
        },
      };
      if let Some(close) = close {
        if flush(out, lit_start, i) {
          return true;
        }
        if let Some(capped) = hooks.resolve_braced(&input[i + 2..close], out, depth) {
          if capped {
            return true;
          }
          (i, lit_start) = (close + 1, close + 1);
        } else {
          if brace_matches.is_none() {
            brace_matches = Some(build_brace_matches(bytes, i + 1, esc_bs));
          }
          if push_str_capped(out, "$", cap) {
            return true;
          }
          (i, lit_start) = (i + 1, i + 1);
        }
      } else {
        i += 1;
      }
    } else if unbraced && bytes.get(i + 1).is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_') {
      if flush(out, lit_start, i) {
        return true;
      }
      let mut end = i + 2;
      while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
      }
      if hooks.resolve_unbraced(&input[i + 1..end], out, depth) {
        return true;
      }
      (i, lit_start) = (end, end);
    } else {
      i += 1;
    }
  }
  flush(out, lit_start, len)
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

/// Minimal file-reading abstraction so `.env` loading stays pure and WASM-compatible.
pub trait FileReader {
  fn read_to_string(&self, path: &str) -> Result<String, EnvError>;
}

/// Path-confined native filesystem [`FileReader`] rooted at `base_dir`.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub struct FsFileReader {
  base_dir: std::path::PathBuf,
  anchor: Option<std::sync::Arc<CapDir>>,
}
#[cfg(not(target_arch = "wasm32"))]
impl FsFileReader {
  pub fn new(base_dir: impl Into<std::path::PathBuf>) -> Self {
    let base_dir = base_dir.into();
    let anchor = open_dir_leaf_nofollow(&base_dir).ok().map(std::sync::Arc::new);
    Self { base_dir, anchor }
  }
}
#[cfg(not(target_arch = "wasm32"))]
fn map_env_io(e: std::io::Error, display_path: &std::path::Path) -> EnvError {
  let disp = display_path.display();
  match e.kind() {
    std::io::ErrorKind::NotFound => EnvError::NotFound(disp.to_string()),
    std::io::ErrorKind::PermissionDenied => EnvError::PermissionDenied(format!("{disp}: {e}")),
    _ => {
      let (msg, prefix) = (e.to_string(), format!("{disp}: "));
      EnvError::Io(if msg.starts_with(&prefix) { msg } else { format!("{prefix}{msg}") })
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub fn read_bounded_regular_file(target: &std::path::Path, display_path: &std::path::Path, max_bytes: usize) -> Result<String, EnvError> {
  read_bounded_string_display(target, display_path, max_bytes).map_err(|e| map_env_io(e, display_path))
}
#[cfg(not(target_arch = "wasm32"))]
impl FileReader for FsFileReader {
  fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
    if path.as_bytes().contains(&0) {
      return Err(EnvError::PermissionDenied(format!("{path}: path contains NUL byte")));
    }
    let rel = std::path::Path::new(path);
    if has_traversal_or_abs(rel) {
      return Err(EnvError::PermissionDenied(format!("{path}: path escapes base directory")));
    }
    let full = self.base_dir.join(rel);
    let owned_anchor;
    let anchor = match &self.anchor {
      Some(dir) => dir.as_ref(),
      None => {
        owned_anchor = open_dir_leaf_nofollow(&self.base_dir).map_err(|e| map_env_io(e, &full))?;
        &owned_anchor
      }
    };
    read_bounded_string_in_dir(anchor, rel, &full, DEFAULT_MAX_ENV_FILE_BYTES)
      .map_err(|e| if is_symlink_io_error(&e, anchor, rel) { EnvError::PermissionDenied(format!("{}: symlink rejected", full.display())) } else { map_env_io(e, &full) })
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
      let val = if is_sensitive_key(k) { "[REDACTED]" } else { v.as_str() };
      map.entry(k, &val);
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

fn effective_mode<'a>(mode: Option<&'a str>, penv: &'a BTreeMap<String, String>) -> &'a str {
  mode.map(str::trim).filter(|m| !m.is_empty()).or_else(|| penv.get("CORDIS_ENV").map(|m| m.trim()).filter(|m| !m.is_empty())).unwrap_or("development")
}

fn dir_prefix(env_dir: Option<&str>) -> Result<String, EnvError> {
  let Some(raw) = env_dir.map(str::trim).filter(|r| !r.is_empty() && *r != "." && *r != "./") else {
    return Ok("./".into());
  };
  validate_rel_path(raw, "env_dir")?;
  let trimmed = raw.trim_end_matches('/');
  if trimmed.is_empty() { Err(EnvError::Config("env_dir must be a relative path".into())) } else { Ok(format!("{trimmed}/")) }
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
  let mode = effective_mode(config.mode.as_deref(), process_env);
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
  let (mut merged, mut indices, mut sources, mut diagnostics) = (Vec::<(String, String)>::new(), HashMap::<String, usize>::new(), BTreeMap::<String, EnvValueSource>::new(), Vec::new());

  for file in files {
    let content = match reader.read_to_string(file) {
      Ok(c) => c,
      Err(EnvError::NotFound(_)) if !explicit => continue,
      Err(err) => return Err(err),
    };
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
  let prefixes: Option<Vec<&str>> = (!config.env_prefix.is_empty()).then(|| config.env_prefix.iter().map(String::as_str).filter(|p| !p.is_empty()).collect());
  let keep = |k: &str| prefixes.as_ref().is_none_or(|ps| ps.iter().any(|p| k.starts_with(p)));
  for k in process_env.keys().filter(|k| keep(k)) {
    sources.insert(k.clone(), EnvValueSource::ProcessEnv);
  }
  let mut expanded = expand_env(&merged, process_env);
  let file_keys: Vec<String> = merged.into_iter().map(|(k, _)| k).filter(|k| keep(k)).collect();
  if prefixes.is_some() {
    expanded.retain(|k, _| {
      let ok = keep(k);
      if !ok {
        sources.remove(k);
      }
      ok
    });
  }
  Ok(LoadedEnv { env: EnvMap::new(expanded), file_keys, diagnostics, sources })
}

/// Loads `.env` files in priority order, merges beneath `process_env`, and applies prefix rules.
pub fn load_env_with_config(reader: &dyn FileReader, process_env: &BTreeMap<String, String>, config: &EnvConfig) -> Result<LoadedEnv, EnvError> {
  let files = try_resolve_env_files(config, process_env)?;
  load_env_from_files(reader, process_env, &files, !config.env_file_path.is_empty(), config)
}

/// Zero-regex `.env` parser with diagnostics and DoS-bounded `dotenv-expand` variable expansion.
pub mod parser {
  use std::borrow::Cow;
  use std::collections::{BTreeMap, HashMap, HashSet};
  use std::fmt;

  use serde::{Deserialize, Serialize};

  use super::{ExpandHooks, expand_template, push_str_capped};

  pub const MAX_EXPANDED_VALUE_BYTES: usize = 1024 * 1024;
  pub const MAX_TOTAL_EXPANDED_BYTES: usize = 16 * 1024 * 1024;
  pub const MAX_EXPANDED_ENTRIES: usize = 4_096;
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

  pub fn parse_dotenv_with_diagnostics(src: &str, file: Option<&str>) -> ParsedDotenv {
    let normalized = if src.as_bytes().contains(&b'\r') { Cow::Owned(src.replace("\r\n", "\n").replace('\r', "\n")) } else { Cow::Borrowed(src) };
    let (bytes, len, mut i, mut line) = (normalized.as_bytes(), normalized.len(), 0, 1usize);
    let (mut entries, mut index_by_key, mut diagnostics) = (Vec::<ParsedEnvEntry>::new(), HashMap::<&str, usize>::new(), Vec::new());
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
    let mut diag = |line: usize, kind: EnvParseDiagnosticKind, message: String| diagnostics.push(EnvParseDiagnostic { file: file.map(str::to_string), line, kind, message });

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
      if normalized[i..].starts_with("export") && bytes.get(i + 6).is_some_and(|&b| matches!(b, b' ' | b'\t')) {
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
            let Some(next) = normalized[i + 1..].chars().next() else { break };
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
            let Some(ch) = normalized[i..].chars().next() else { break };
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
        index_by_key.insert(key, entries.len());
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
    total_bytes: usize,
  }
  impl<'a> ExpandCtx<'a> {
    fn remaining_bytes(&self) -> usize {
      MAX_TOTAL_EXPANDED_BYTES.saturating_sub(self.total_bytes)
    }
    fn value_cap(&self) -> usize {
      MAX_EXPANDED_VALUE_BYTES.min(self.remaining_bytes())
    }
    fn memoize(&mut self, key: &'a str, mut val: String) {
      if self.memo.len() >= MAX_EXPANDED_ENTRIES {
        return;
      }
      let rem = self.remaining_bytes();
      if val.len() > rem {
        val.truncate(val.floor_char_boundary(rem));
      }
      self.total_bytes = self.total_bytes.saturating_add(val.len());
      self.memo.insert(key, val);
    }
  }
  struct EnvExpandDriver<'a, 'b> {
    ctx: &'b mut ExpandCtx<'a>,
    tainted: &'b mut bool,
  }

  /// Expands variable references in `parsed` against `process_env` and earlier entries.
  pub fn expand_env(parsed: &[(String, String)], process_env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    if parsed.is_empty() {
      return process_env.clone();
    }
    let raw: HashMap<&str, &str> = parsed.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let mut ctx = ExpandCtx { process_env, raw, memo: HashMap::with_capacity(parsed.len().min(MAX_EXPANDED_ENTRIES)), active: HashSet::new(), remaining_steps: MAX_EXPANSION_STEPS, total_bytes: 0 };
    for (key, _) in parsed {
      if ctx.memo.len() >= MAX_EXPANDED_ENTRIES || ctx.remaining_bytes() == 0 {
        break;
      }
      let k = key.as_str();
      if process_env.get(k).is_some_and(|v| !v.is_empty()) || ctx.memo.contains_key(k) {
        continue;
      }
      let val = ctx.raw[k];
      let cap = ctx.value_cap();
      (ctx.remaining_steps, _) = (MAX_EXPANSION_STEPS, ctx.active.insert(k));
      let (mut out, mut tainted) = (String::with_capacity(val.len().min(cap)), false);
      expand_template(val, &mut out, 0, &mut EnvExpandDriver { ctx: &mut ctx, tainted: &mut tainted });
      ctx.active.remove(k);
      ctx.memoize(k, out);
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
      Some(self.ctx.value_cap())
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
      Some(if let Some((pos, op)) = op {
        let use_fallback = match lookup_var(&expr[..pos], self.ctx, self.tainted, depth) {
          Some(v) => match op {
            ":-" if !v.is_empty() => return Some(push_str_capped(out, &v, self.max_bytes())),
            "-" => return Some(push_str_capped(out, &v, self.max_bytes())),
            ":+" => !v.is_empty(),
            ":-" | "+" => true,
            _ => false,
          },
          None => matches!(op, ":-" | "-"),
        };
        use_fallback && expand_template(&expr[pos + op.len()..], out, depth + 1, self)
      } else {
        lookup_var(expr, self.ctx, self.tainted, depth).is_some_and(|val| push_str_capped(out, &val, self.max_bytes()))
      })
    }
    fn resolve_unbraced(&mut self, name: &str, out: &mut String, depth: usize) -> bool {
      lookup_var(name, self.ctx, self.tainted, depth).is_some_and(|val| push_str_capped(out, &val, self.max_bytes()))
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
    let cap = ctx.value_cap();
    if depth + 1 >= MAX_EXPANSION_DEPTH || ctx.remaining_steps == 0 || cap == 0 {
      *tainted = true;
      return Some(Cow::Borrowed(""));
    }
    ctx.remaining_steps -= 1;
    ctx.active.insert(key_ref);
    let (mut out, mut child_tainted) = (String::with_capacity(raw.len().min(cap)), false);
    expand_template(raw, &mut out, depth + 1, &mut EnvExpandDriver { ctx, tainted: &mut child_tainted });
    ctx.active.remove(key_ref);
    if child_tainted {
      *tainted = true;
    } else {
      ctx.memoize(key_ref, out.clone());
    }
    Some(Cow::Owned(out))
  }
}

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
  use super::{EnvConfig, EnvError, EnvLoadOptions, EnvMap, EnvValueSource, FileReader, effective_mode, load_env_from_files, try_resolve_env_files};
  use super::{EnvParseDiagnostic, LoadedEnv};

  #[derive(Debug, Clone, PartialEq)]
  pub struct CliEnvResult {
    pub loaded: LoadedEnv,
    pub disabled: bool,
    pub mode: String,
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn resolve_effective_mode(opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> String {
    effective_mode(opts.mode.as_deref(), penv).to_string()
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
    opts
      .env_files
      .iter()
      .map(|raw| {
        if raw.as_bytes().contains(&0) {
          Err(EnvError::Config("env_file_path must not contain NUL bytes".into()))
        } else if raw.trim().is_empty() {
          Err(EnvError::Config("env_file_path must not contain empty file paths".into()))
        } else {
          Ok(raw.trim().to_string())
        }
      })
      .collect()
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn load_cli_env_with_reader(reader: &dyn FileReader, penv: &BTreeMap<String, String>, opts: &EnvLoadOptions) -> Result<CliEnvResult, EnvError> {
    let mode = resolve_effective_mode(opts, penv);
    if opts.no_env {
      let sources = penv.keys().map(|k| (k.clone(), EnvValueSource::ProcessEnv)).collect();
      return Ok(CliEnvResult { loaded: LoadedEnv { env: EnvMap::new(penv.clone()), file_keys: Vec::new(), diagnostics: Vec::new(), sources }, disabled: true, mode });
    }
    let cfg = build_env_config(opts);
    let files = if opts.env_files.is_empty() { try_resolve_env_files(&cfg, penv)? } else { resolve_cli_env_files(opts, penv)? };
    let loaded = load_env_from_files(reader, penv, &files, !opts.env_files.is_empty(), &cfg)?;
    Ok(CliEnvResult { loaded, disabled: false, mode })
  }

  #[cfg(not(target_arch = "wasm32"))]
  struct ExplicitCliEnvReader(std::path::PathBuf);
  #[cfg(not(target_arch = "wasm32"))]
  impl FileReader for ExplicitCliEnvReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
      if path.as_bytes().contains(&0) {
        return Err(EnvError::Config(format!("{path}: path contains NUL byte")));
      }
      let full = crate::resolve_relative_path(&self.0, path);
      super::read_bounded_regular_file(&full, &full, super::DEFAULT_MAX_ENV_FILE_BYTES)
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
    if !opts.env_files.is_empty() { load_cli_env_with_reader(&ExplicitCliEnvReader(base_dir), penv, opts) } else { load_cli_env_with_reader(&super::FsFileReader::new(base_dir), penv, opts) }
  }

  const DANGEROUS_ENV_PREFIXES: &[&str] = &["LD_", "DYLD_", "RUSTC", "RUSTDOC", "CARGO_BUILD_", "CARGO_TARGET_", "CARGO_ENV_", "CARGO_REGISTRIES_", "CARGO_HTTP_", "CARGO_NET_"];
  const DANGEROUS_ENV_EXACT: &[&str] = &[
    "PATH", "IFS", "ENV", "BASH_ENV", "ZDOTDIR", "GCONV_PATH", "LOCPATH", "HOSTALIASES", "RESOLV_HOST_CONF", "TMPDIR", "WASI_SDK_PATH", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_HOME",
    "PYTHONPATH", "PYTHONSTARTUP", "PYTHONUSERBASE", "NODE_OPTIONS", "NODE_PATH", "GOFLAGS", "GOENV", "GOPATH", "GOCACHE", "CC", "CXX",
  ];

  /// Returns `true` if `key` is an invalid or security-sensitive environment variable name.
  pub fn is_dangerous_env_key(key: &str) -> bool {
    let t = key.trim();
    key.bytes().any(|b| b == b'=' || b == 0)
      || t.is_empty()
      || DANGEROUS_ENV_PREFIXES.iter().any(|p| t.len() >= p.len() && t.as_bytes()[..p.len()].eq_ignore_ascii_case(p.as_bytes()))
      || DANGEROUS_ENV_EXACT.iter().any(|e| t.eq_ignore_ascii_case(e))
  }
  pub fn extra_env_pairs(loaded: &LoadedEnv) -> Vec<(String, String)> {
    loaded
      .file_keys
      .iter()
      .filter_map(|k| {
        if is_dangerous_env_key(k) {
          eprintln!("cordis warning: ignoring dangerous .env key `{k}`");
          None
        } else {
          loaded.env.get(k).map(|v| (k.clone(), v.to_string()))
        }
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

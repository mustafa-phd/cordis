//! Path-confined `.env` file loader, zero-regex `.env` parser, and depth-bounded variable expansion.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};

#[cfg(not(target_arch = "wasm32"))]
use crate::{CapDir, has_traversal_or_abs, is_symlink_io_error, open_dir_leaf_nofollow, read_bounded_string_display, read_bounded_string_in_dir};
pub use parser::{EnvParseDiagnostic, EnvParseDiagnosticKind, ParsedDotenv, ParsedEnvEntry, expand_env, parse_dotenv, parse_dotenv_with_diagnostics};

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

pub fn push_str_capped(out: &mut String, s: &str, max_bytes: Option<usize>) -> bool {
  let Some(cap) = max_bytes else {
    out.push_str(s);
    return false;
  };
  let rem = cap.saturating_sub(out.len());
  let cut = if s.len() <= rem { s.len() } else { s.floor_char_boundary(rem) };
  out.push_str(&s[..cut]);
  out.len() >= cap || cut < s.len()
}

fn build_brace_map(b: &[u8], start: usize, esc_bs: bool) -> HashMap<usize, usize> {
  let (mut st, mut map, mut j) = (Vec::new(), HashMap::new(), start);
  while j < b.len() {
    match b[j] {
      b'\\' if esc_bs && j + 1 < b.len() => j += 2,
      b'$' if b.get(j + 1) == Some(&b'{') => (st.push(j), j += 2).0,
      b'}' => (st.pop().into_iter().for_each(|o| _ = map.insert(o, j)), j += 1).0,
      _ => j += 1,
    }
  }
  map
}

pub fn expand_template(input: &str, out: &mut String, depth: usize, hooks: &mut impl ExpandHooks) -> bool {
  if depth >= hooks.max_depth() {
    hooks.on_depth_exceeded();
    return false;
  }
  let (b, cap) = (input.as_bytes(), hooks.max_bytes());
  let (esc_bs, esc_dd, unbraced, has_close) = (hooks.escape_backslash_dollar(), hooks.escape_double_dollar_brace(), hooks.expand_unbraced(), b.contains(&b'}'));
  let (mut bmap, mut i, mut lit) = (None::<HashMap<usize, usize>>, 0, 0);
  let flush = |out: &mut String, a: usize, z: usize| a < z && push_str_capped(out, &input[a..z], cap);

  while i < b.len() {
    if esc_bs && b[i] == b'\\' && b.get(i + 1) == Some(&b'$') {
      if flush(out, lit, i) || push_str_capped(out, "$", cap) {
        return true;
      }
      (i, lit) = (i + 2, i + 2);
    } else if b[i] != b'$' {
      i += 1;
    } else if esc_dd && b.get(i + 1..i + 3) == Some(b"${".as_slice()) {
      if flush(out, lit, i) || push_str_capped(out, "${", cap) {
        return true;
      }
      (i, lit) = (i + 3, i + 3);
    } else if has_close && b.get(i + 1) == Some(&b'{') {
      let Some(&close) = bmap.get_or_insert_with(|| build_brace_map(b, i, esc_bs)).get(&i) else {
        i += 1;
        continue;
      };
      if flush(out, lit, i) {
        return true;
      }
      match hooks.resolve_braced(&input[i + 2..close], out, depth) {
        Some(true) => return true,
        Some(false) => (i, lit) = (close + 1, close + 1),
        None => {
          if push_str_capped(out, "$", cap) {
            return true;
          }
          (i, lit) = (i + 1, i + 1);
        }
      }
    } else if unbraced && b.get(i + 1).is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_') {
      if flush(out, lit, i) {
        return true;
      }
      let end = (i + 2..b.len()).find(|&k| !b[k].is_ascii_alphanumeric() && b[k] != b'_').unwrap_or(b.len());
      if hooks.resolve_unbraced(&input[i + 1..end], out, depth) {
        return true;
      }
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EnvConfig {
  pub populate: bool,
  pub mode: Option<String>,
  pub env_dir: Option<String>,
  pub env_file_path: Vec<String>,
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

pub trait FileReader {
  fn read_to_string(&self, path: &str) -> Result<String, EnvError>;
}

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
fn map_env_io(e: std::io::Error, p: &std::path::Path) -> EnvError {
  let d = p.display();
  match e.kind() {
    std::io::ErrorKind::NotFound => EnvError::NotFound(d.to_string()),
    std::io::ErrorKind::PermissionDenied => EnvError::PermissionDenied(format!("{d}: {e}")),
    _ => EnvError::Io(if e.to_string().starts_with(&format!("{d}: ")) { e.to_string() } else { format!("{d}: {e}") }),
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
    let owned;
    let anchor = match &self.anchor {
      Some(dir) => dir.as_ref(),
      None => {
        owned = open_dir_leaf_nofollow(&self.base_dir).map_err(|e| map_env_io(e, &full))?;
        &owned
      }
    };
    read_bounded_string_in_dir(anchor, rel, &full, DEFAULT_MAX_ENV_FILE_BYTES)
      .map_err(|e| if is_symlink_io_error(&e, anchor, rel) { EnvError::PermissionDenied(format!("{}: symlink rejected", full.display())) } else { map_env_io(e, &full) })
  }
}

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
    f.debug_map().entries(self.values.iter().map(|(k, v)| (k, if is_sensitive_key(k) { "[REDACTED]" } else { v.as_str() }))).finish()
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoadedEnv {
  pub env: EnvMap,
  pub file_keys: Vec<String>,
  pub diagnostics: Vec<EnvParseDiagnostic>,
  pub sources: BTreeMap<String, EnvValueSource>,
}

pub fn is_sensitive_key(key: &str) -> bool {
  const MARKERS: &[&str] = &["SECRET", "TOKEN", "PASSWORD", "PASSWD", "PRIVATE", "CREDENTIAL", "AUTH", "API_KEY", "ACCESS_KEY", "SIGNING_KEY", "ENCRYPTION_KEY"];
  let u = key.to_ascii_uppercase();
  MARKERS.iter().any(|m| u.contains(m))
}

fn validate_rel_path(raw: &str, field: &str) -> Result<(), EnvError> {
  let b = raw.as_bytes();
  let err = if b.contains(&0) {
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
  Err(EnvError::Config(format!("{field} {err}")))
}

pub fn try_resolve_env_files(config: &EnvConfig, process_env: &BTreeMap<String, String>) -> Result<Vec<String>, EnvError> {
  let prefix = match config.env_dir.as_deref().map(str::trim).filter(|r| !matches!(*r, "" | "." | "./")) {
    None => "./".into(),
    Some(raw) => {
      validate_rel_path(raw, "env_dir")?;
      let t = raw.trim_end_matches('/');
      if t.is_empty() {
        return Err(EnvError::Config("env_dir must be a relative path".into()));
      }
      format!("{t}/")
    }
  };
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

pub fn load_env_from_files(reader: &dyn FileReader, process_env: &BTreeMap<String, String>, files: &[String], explicit: bool, config: &EnvConfig) -> Result<LoadedEnv, EnvError> {
  if explicit && files.is_empty() {
    return Err(EnvError::Config("env_file_path must contain at least one non-empty file path".into()));
  }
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
      sources.insert(e.key.clone(), EnvValueSource::File { file: file.clone(), line: e.line });
      if let Some(&idx) = indices.get(&e.key) {
        merged[idx].1 = e.value;
      } else {
        indices.insert(e.key.clone(), merged.len());
        merged.push((e.key, e.value));
      }
    }
  }
  let prefixes: Option<Vec<&str>> = (!config.env_prefix.is_empty()).then(|| config.env_prefix.iter().map(String::as_str).filter(|p| !p.is_empty()).collect());
  let keep = |k: &str| prefixes.as_ref().is_none_or(|ps| ps.iter().any(|p| k.starts_with(p)));
  process_env.keys().filter(|k| keep(k)).for_each(|k| _ = sources.insert(k.clone(), EnvValueSource::ProcessEnv));
  let mut expanded = expand_env(&merged, process_env);
  let file_keys = merged.into_iter().map(|(k, _)| k).filter(|k| keep(k)).collect();
  if prefixes.is_some() {
    expanded.retain(|k, _| {
      keep(k) || {
        sources.remove(k);
        false
      }
    });
  }
  Ok(LoadedEnv { env: EnvMap::new(expanded), file_keys, diagnostics, sources })
}

pub fn load_env_with_config(reader: &dyn FileReader, process_env: &BTreeMap<String, String>, config: &EnvConfig) -> Result<LoadedEnv, EnvError> {
  let files = try_resolve_env_files(config, process_env)?;
  load_env_from_files(reader, process_env, &files, !config.env_file_path.is_empty(), config)
}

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
  pub const MAX_EXPANSION_STEPS: usize = 4_096;
  pub const MAX_TOTAL_EXPANSION_STEPS: usize = 65_536;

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
    let norm = if src.contains('\r') { Cow::Owned(src.replace("\r\n", "\n").replace('\r', "\n")) } else { Cow::Borrowed(src) };
    let (mut rest, mut line) = (norm.as_ref(), 1usize);
    let (mut entries, mut by_key, mut diagnostics) = (Vec::<ParsedEnvEntry>::new(), HashMap::<&str, usize>::new(), Vec::new());
    let mut diag = |line, kind, message| diagnostics.push(EnvParseDiagnostic { file: file.map(str::to_string), line, kind, message });
    let drop_eol = |s: &mut &str| *s = s.find('\n').map_or("", |n| &s[n..]);

    while !rest.is_empty() {
      let trimmed = rest.trim_start_matches([' ', '\t', '\n']);
      line += rest[..rest.len() - trimmed.len()].bytes().filter(|&b| b == b'\n').count();
      rest = trimmed;
      if rest.is_empty() {
        break;
      }
      if rest.starts_with('#') {
        drop_eol(&mut rest);
        continue;
      }
      let entry_line = line;
      if let Some(after) = rest.strip_prefix("export").filter(|s| s.starts_with([' ', '\t'])) {
        rest = after.trim_start_matches([' ', '\t']);
      }
      let sep = rest.find(['=', ':', '\n']);
      if sep.is_none_or(|p| rest.as_bytes()[p] == b'\n') {
        diag(entry_line, EnvParseDiagnosticKind::MissingSeparator, "missing '=' or ':' separator".into());
        drop_eol(&mut rest);
        continue;
      }
      let sep = sep.unwrap_or(0);
      let key = rest[..sep].trim();
      rest = rest[sep + 1..].trim_start_matches([' ', '\t']);
      if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) {
        diag(entry_line, EnvParseDiagnosticKind::InvalidKey, if key.is_empty() { "empty environment variable key".into() } else { format!("invalid environment variable key '{key}'") });
        drop_eol(&mut rest);
        continue;
      }
      let value = if rest.is_empty() || rest.starts_with('\n') {
        String::new()
      } else if matches!(rest.as_bytes()[0], b'"' | b'\'' | b'`') {
        let (quote, mut val, mut closed) = (rest.as_bytes()[0] as char, String::new(), false);
        let mut chars = rest[1..].char_indices();
        let mut end = rest.len();
        while let Some((idx, ch)) = chars.next() {
          if quote == '"'
            && ch == '\\'
            && let Some((_, next)) = chars.next()
          {
            line += usize::from(next == '\n');
            match next {
              'n' => val.push('\n'),
              'r' => val.push('\r'),
              't' => val.push('\t'),
              '"' | '\\' => val.push(next),
              o => (val.push('\\'), val.push(o)).0,
            }
          } else if ch == quote {
            (end, closed) = (1 + idx + ch.len_utf8(), true);
            break;
          } else {
            line += usize::from(ch == '\n');
            val.push(ch);
          }
        }
        rest = &rest[end..];
        if !closed {
          diag(entry_line, EnvParseDiagnosticKind::UnclosedQuote, format!("unclosed {quote} quote"));
        }
        drop_eol(&mut rest);
        val
      } else {
        let stop = rest.find(['\n', '#']).unwrap_or(rest.len());
        let val = rest[..stop].trim().to_string();
        rest = &rest[stop..];
        drop_eol(&mut rest);
        val
      };
      if let Some(&idx) = by_key.get(key) {
        (entries[idx].value, entries[idx].line) = (value, entry_line);
      } else {
        by_key.insert(key, entries.len());
        entries.push(ParsedEnvEntry { key: key.to_string(), value, line: entry_line });
      }
    }
    ParsedDotenv { entries, diagnostics }
  }

  pub fn parse_dotenv(src: &str) -> Vec<(String, String)> {
    parse_dotenv_with_diagnostics(src, None).entries.into_iter().map(|e| (e.key, e.value)).collect()
  }

  struct EnvExpander<'a> {
    process_env: &'a BTreeMap<String, String>,
    raw: HashMap<&'a str, &'a str>,
    memo: HashMap<&'a str, String>,
    active: HashSet<&'a str>,
    rem_steps: usize,
    total_rem_steps: usize,
    total_bytes: usize,
    cap: usize,
    tainted: bool,
  }
  impl<'a> EnvExpander<'a> {
    fn value_cap(&self) -> usize {
      MAX_EXPANDED_VALUE_BYTES.min(MAX_TOTAL_EXPANDED_BYTES.saturating_sub(self.total_bytes))
    }
    fn memoize(&mut self, key: &'a str, mut val: String) {
      let rem = MAX_TOTAL_EXPANDED_BYTES.saturating_sub(self.total_bytes);
      if val.len() > rem {
        val.truncate(val.floor_char_boundary(rem));
      }
      self.total_bytes = self.total_bytes.saturating_add(val.len()).min(MAX_TOTAL_EXPANDED_BYTES);
      if self.memo.len() < MAX_EXPANDED_ENTRIES {
        self.memo.insert(key, val);
      }
    }
    fn eval(&mut self, key: &'a str, raw: &'a str, depth: usize, cap: usize) -> (String, bool) {
      self.active.insert(key);
      let (saved_cap, saved_tainted) = (std::mem::replace(&mut self.cap, cap), std::mem::replace(&mut self.tainted, false));
      let mut out = String::with_capacity(raw.len().min(cap));
      expand_template(raw, &mut out, depth, self);
      let child_tainted = self.tainted;
      (self.cap, self.tainted) = (saved_cap, saved_tainted || child_tainted);
      self.active.remove(key);
      (out, child_tainted)
    }
    fn lookup(&mut self, name: &str, depth: usize) -> Option<Cow<'a, str>> {
      if let Some(val) = self.process_env.get(name) {
        return Some(Cow::Borrowed(val.as_str()));
      }
      if let Some(val) = self.memo.get(name) {
        return Some(Cow::Owned(val.clone()));
      }
      if self.active.contains(name) {
        self.tainted = true;
        return Some(Cow::Borrowed(""));
      }
      let (&key_ref, &raw) = self.raw.get_key_value(name)?;
      let cap = self.value_cap();
      if cap == 0 || depth + 1 >= MAX_EXPANSION_DEPTH || self.rem_steps == 0 || self.total_rem_steps == 0 {
        self.tainted = true;
        return Some(Cow::Borrowed(""));
      }
      (self.rem_steps, self.total_rem_steps) = (self.rem_steps - 1, self.total_rem_steps - 1);
      let (out, child_tainted) = self.eval(key_ref, raw, depth + 1, cap);
      if child_tainted {
        self.total_bytes = self.total_bytes.saturating_add(out.len()).min(MAX_TOTAL_EXPANDED_BYTES);
      } else {
        self.memoize(key_ref, out.clone());
      }
      Some(Cow::Owned(out))
    }
  }
  impl ExpandHooks for EnvExpander<'_> {
    fn max_depth(&self) -> usize {
      MAX_EXPANSION_DEPTH
    }
    fn max_bytes(&self) -> Option<usize> {
      Some(self.cap)
    }
    fn escape_backslash_dollar(&self) -> bool {
      true
    }
    fn expand_unbraced(&self) -> bool {
      true
    }
    fn on_depth_exceeded(&mut self) {
      self.tainted = true;
    }
    fn resolve_braced(&mut self, expr: &str, out: &mut String, depth: usize) -> Option<bool> {
      let b = expr.as_bytes();
      let op = b.iter().enumerate().find_map(|(i, &c)| match (c, b.get(i + 1)) {
        (b':', Some(b'-')) => Some((i, ":-")),
        (b':', Some(b'+')) => Some((i, ":+")),
        (b'-', _) => Some((i, "-")),
        (b'+', _) => Some((i, "+")),
        _ => None,
      });
      Some(if let Some((pos, op)) = op {
        let fb = match self.lookup(&expr[..pos], depth) {
          Some(v) => match op {
            ":-" if !v.is_empty() => return Some(push_str_capped(out, &v, self.max_bytes())),
            "-" => return Some(push_str_capped(out, &v, self.max_bytes())),
            ":+" => !v.is_empty(),
            ":-" | "+" => true,
            _ => false,
          },
          None => matches!(op, ":-" | "-"),
        };
        fb && expand_template(&expr[pos + op.len()..], out, depth + 1, self)
      } else {
        self.lookup(expr, depth).is_some_and(|v| push_str_capped(out, &v, self.max_bytes()))
      })
    }
    fn resolve_unbraced(&mut self, name: &str, out: &mut String, depth: usize) -> bool {
      self.lookup(name, depth).is_some_and(|v| push_str_capped(out, &v, self.max_bytes()))
    }
  }

  pub fn expand_env(parsed: &[(String, String)], process_env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    if parsed.is_empty() {
      return process_env.clone();
    }
    let mut exp = EnvExpander {
      process_env,
      raw: parsed.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect(),
      memo: HashMap::with_capacity(parsed.len().min(MAX_EXPANDED_ENTRIES)),
      active: HashSet::new(),
      rem_steps: MAX_EXPANSION_STEPS,
      total_rem_steps: MAX_TOTAL_EXPANSION_STEPS,
      total_bytes: 0,
      cap: MAX_EXPANDED_VALUE_BYTES,
      tainted: false,
    };
    for (key, _) in parsed {
      let k = key.as_str();
      if exp.memo.len() >= MAX_EXPANDED_ENTRIES {
        break;
      }
      if process_env.contains_key(k) || exp.memo.contains_key(k) {
        continue;
      }
      let cap = exp.value_cap();
      if cap == 0 {
        exp.memoize(k, String::new());
        continue;
      }
      exp.rem_steps = MAX_EXPANSION_STEPS.min(exp.total_rem_steps);
      let (out, _) = exp.eval(k, exp.raw[k], 0, cap);
      exp.memoize(k, out);
    }
    let mut env = process_env.clone();
    exp.memo.into_iter().filter(|(k, _)| !process_env.contains_key(*k)).for_each(|(k, v)| _ = env.insert(k.to_string(), v));
    env
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EnvLoadOptions {
  pub mode: Option<String>,
  pub env_files: Vec<String>,
  pub no_env: bool,
  pub env_prefix: Option<String>,
}
impl Default for EnvLoadOptions {
  fn default() -> Self {
    Self { mode: None, env_files: Vec::new(), no_env: false, env_prefix: Some(DEFAULT_ENV_PREFIX.into()) }
  }
}

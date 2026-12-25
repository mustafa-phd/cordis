use crate::ensure;
use crate::macros::{FxHashMap, FxHashSet};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use cordis_fs::{CapDir, has_traversal_or_abs, is_symlink_io_error, open_dir_leaf_nofollow, read_bounded_string_display, read_bounded_string_in_dir};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt;

pub_structs! {
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] #[serde(default)]
  pub struct EnvConfig { populate: bool, mode: Option<String>, env_dir: Option<String>, env_file_path: Vec<String>, env_prefix: Vec<String> }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] #[serde(default)]
  pub struct LoadedEnv { env: EnvMap, file_keys: Vec<String>, diagnostics: Vec<EnvParseDiagnostic>, sources: BTreeMap<String, EnvValueSource> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(default)]
  pub struct EnvLoadOptions { mode: Option<String>, env_files: Vec<String>, no_env: bool, env_prefix: Option<String> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct EnvParseDiagnostic { file: Option<String>, line: usize, kind: EnvParseDiagnosticKind, message: String }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ParsedEnvEntry { key: String, value: String, line: usize }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ParsedDotenv { entries: Vec<ParsedEnvEntry>, diagnostics: Vec<EnvParseDiagnostic> }
}
#[cfg(feature = "runtime")]
pub_structs! {
  #[derive(Debug, Clone, PartialEq)] pub struct CliEnvResult { loaded: LoadedEnv, disabled: bool, mode: String }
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
fn build_brace_map(b: &[u8], start: usize, esc_bs: bool) -> FxHashMap<usize, usize> {
  let (mut st, mut map, mut j) = (Vec::new(), FxHashMap::default(), start);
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
#[inline]
fn find_matching_brace(b: &[u8], open: usize, esc_bs: bool) -> Option<usize> {
  let (mut depth, mut j) = (1usize, open + 2);
  while j < b.len() {
    match b[j] {
      b'\\' if esc_bs && j + 1 < b.len() => j += 2,
      b'$' if b.get(j + 1) == Some(&b'{') => {
        depth += 1;
        j += 2;
      }
      b'}' => {
        depth -= 1;
        if depth == 0 {
          return Some(j);
        }
        j += 1;
      }
      _ => j += 1,
    }
  }
  None
}

pub fn expand_template(input: &str, out: &mut String, depth: usize, hooks: &mut impl ExpandHooks) -> bool {
  if depth >= hooks.max_depth() {
    hooks.on_depth_exceeded();
    return false;
  }
  let (b, cap) = (input.as_bytes(), hooks.max_bytes());
  let Some(first_dollar) = b.iter().position(|&c| c == b'$') else {
    return push_str_capped(out, input, cap);
  };
  let (esc_bs, esc_dd, unbraced) = (hooks.escape_backslash_dollar(), hooks.escape_double_dollar_brace(), hooks.expand_unbraced());
  let (mut bmap, mut lit) = (None::<FxHashMap<usize, usize>>, 0);
  let mut i = if esc_bs && first_dollar > 0 && b[first_dollar - 1] == b'\\' { first_dollar - 1 } else { first_dollar };
  let flush = |out: &mut String, a: usize, z: usize| a < z && push_str_capped(out, &input[a..z], cap);
  while i < b.len() {
    if esc_bs && b[i] == b'\\' && b.get(i + 1) == Some(&b'$') {
      if flush(out, lit, i) || push_str_capped(out, "$", cap) {
        return true;
      }
      (i, lit) = (i + 2, i + 2);
    } else if b[i] != b'$' {
      if let Some(rel) = b[i + 1..].iter().position(|&c| c == b'$') {
        let next = i + 1 + rel;
        i = if esc_bs && b[next - 1] == b'\\' { next - 1 } else { next };
      } else {
        break;
      }
    } else if esc_dd && b.get(i + 1..i + 3) == Some(b"${".as_slice()) {
      if flush(out, lit, i) || push_str_capped(out, "${", cap) {
        return true;
      }
      (i, lit) = (i + 3, i + 3);
    } else if b.get(i + 1) == Some(&b'{') {
      let close = if let Some(ref map) = bmap {
        match map.get(&i) {
          Some(&c) => c,
          None => {
            i += 1;
            continue;
          }
        }
      } else if let Some(c) = find_matching_brace(b, i, esc_bs) {
        c
      } else {
        let map = bmap.insert(build_brace_map(b, i, esc_bs));
        match map.get(&i) {
          Some(&c) => c,
          None => {
            i += 1;
            continue;
          }
        }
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
impl Default for EnvLoadOptions {
  fn default() -> Self {
    Self { mode: None, env_files: Vec::new(), no_env: false, env_prefix: Some(DEFAULT_ENV_PREFIX.into()) }
  }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvError {
  NotFound(String),
  PermissionDenied(String),
  Io(String),
  Config(String),
}
impl_err!(EnvError, |s, f| {
  let (lbl, m) = match s {
    Self::NotFound(p) => ("file not found", p),
    Self::PermissionDenied(m) => ("permission denied", m),
    Self::Io(m) => ("io error", m),
    Self::Config(m) => ("invalid configuration", m),
  };
  write!(f, "{lbl}: {m}")
});
pub trait FileReader {
  fn read_to_string(&self, path: &str) -> Result<String, EnvError>;
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Debug, Clone)]
pub struct FsFileReader {
  base_dir: std::path::PathBuf,
  anchor: Option<std::sync::Arc<CapDir>>,
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl FsFileReader {
  pub fn new(base_dir: impl Into<std::path::PathBuf>) -> Self {
    let base_dir = base_dir.into();
    let anchor = open_dir_leaf_nofollow(&base_dir).ok().map(std::sync::Arc::new);
    Self { base_dir, anchor }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn map_env_io(e: std::io::Error, p: &std::path::Path) -> EnvError {
  let d = p.display();
  match e.kind() {
    std::io::ErrorKind::NotFound => EnvError::NotFound(d.to_string()),
    std::io::ErrorKind::PermissionDenied => EnvError::PermissionDenied(format!("{d}: {e}")),
    _ => EnvError::Io(if e.to_string().starts_with(&format!("{d}: ")) { e.to_string() } else { format!("{d}: {e}") }),
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn read_bounded_regular_file(target: &std::path::Path, display_path: &std::path::Path, max_bytes: usize) -> Result<String, EnvError> {
  read_bounded_string_display(target, display_path, max_bytes).map_err(|e| map_env_io(e, display_path))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl FileReader for FsFileReader {
  fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
    ensure(!(path.as_bytes().contains(&0)), || EnvError::PermissionDenied(format!("{path}: path contains NUL byte")))?;
    let rel = std::path::Path::new(path);
    ensure(!(has_traversal_or_abs(rel)), || EnvError::PermissionDenied(format!("{path}: path escapes base directory")))?;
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
pub fn is_sensitive_key(key: &str) -> bool {
  let b = key.as_bytes();
  if b.len() < 4 {
    return false;
  }
  for i in 0..=b.len() - 4 {
    let rest = &b[i..];
    let matched = match rest[0].to_ascii_uppercase() {
      b'A' => rest[..4].eq_ignore_ascii_case(b"AUTH") || (rest.len() >= 7 && rest[..7].eq_ignore_ascii_case(b"API_KEY")) || (rest.len() >= 10 && rest[..10].eq_ignore_ascii_case(b"ACCESS_KEY")),
      b'C' => rest.len() >= 10 && rest[..10].eq_ignore_ascii_case(b"CREDENTIAL"),
      b'E' => rest.len() >= 14 && rest[..14].eq_ignore_ascii_case(b"ENCRYPTION_KEY"),
      b'P' => {
        (rest.len() >= 6 && rest[..6].eq_ignore_ascii_case(b"PASSWD"))
          || (rest.len() >= 7 && rest[..7].eq_ignore_ascii_case(b"PRIVATE"))
          || (rest.len() >= 8 && rest[..8].eq_ignore_ascii_case(b"PASSWORD"))
      }
      b'S' => (rest.len() >= 6 && rest[..6].eq_ignore_ascii_case(b"SECRET")) || (rest.len() >= 11 && rest[..11].eq_ignore_ascii_case(b"SIGNING_KEY")),
      b'T' => rest.len() >= 5 && rest[..5].eq_ignore_ascii_case(b"TOKEN"),
      _ => false,
    };
    if matched {
      return true;
    }
  }
  false
}
fn effective_mode_str<'a>(mode: Option<&'a str>, process_env: &'a BTreeMap<String, String>) -> &'a str {
  mode.map(str::trim).filter(|m| !m.is_empty()).or_else(|| process_env.get("CORDIS_ENV").map(|m| m.trim()).filter(|m| !m.is_empty())).unwrap_or("development")
}
pub(crate) fn validate_rel_path(raw: &str, field: &str) -> Result<(), EnvError> {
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
  let mode = effective_mode_str(config.mode.as_deref(), process_env);
  let b = mode.as_bytes();
  if b.iter().any(|&c| matches!(c, 0 | b'/' | b'\\')) || b.windows(2).any(|w| w == b"..") {
    return Err(EnvError::Config(format!("invalid mode {mode:?}: must not contain '/', '\\\\', '..', or NUL bytes")));
  }
  Ok(vec![format!("{prefix}.env"), format!("{prefix}.env.local"), format!("{prefix}.env.{mode}"), format!("{prefix}.env.{mode}.local")])
}
pub fn load_env_from_files(reader: &dyn FileReader, process_env: &BTreeMap<String, String>, files: &[String], explicit: bool, config: &EnvConfig) -> Result<LoadedEnv, EnvError> {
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
pub const MAX_EXPANDED_VALUE_BYTES: usize = 1024 * 1024;
pub const MAX_TOTAL_EXPANDED_BYTES: usize = 64 * 1024 * 1024;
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
impl_disp! {
  EnvParseDiagnosticKind => |self, f| f.write_str(match self { Self::MissingSeparator => "missing separator", Self::InvalidKey => "invalid key", Self::UnclosedQuote => "unclosed quote" });
  EnvParseDiagnostic => |self, f| match &self.file { Some(file) => write!(f, "{file}:{} ({}): {}", self.line, self.kind, self.message), None => write!(f, "line {} ({}): {}", self.line, self.kind, self.message) };
}
pub fn parse_dotenv_with_diagnostics(src: &str, file: Option<&str>) -> ParsedDotenv {
  let norm = if src.as_bytes().contains(&b'\r') {
    let mut out = String::with_capacity(src.len());
    let b = src.as_bytes();
    let (mut i, mut lit) = (0, 0);
    while i < b.len() {
      if b[i] == b'\r' {
        out.push_str(&src[lit..i]);
        out.push('\n');
        i += if b.get(i + 1) == Some(&b'\n') { 2 } else { 1 };
        lit = i;
      } else {
        i += 1;
      }
    }
    out.push_str(&src[lit..]);
    Cow::Owned(out)
  } else {
    Cow::Borrowed(src)
  };
  let (s, sb) = (norm.as_ref(), norm.as_bytes());
  let (mut pos, mut line) = (0usize, 1usize);
  let est = (sb.len() / 32).clamp(8, 1024);
  let (mut entries, mut by_key, mut diagnostics) = (Vec::<ParsedEnvEntry>::with_capacity(est), FxHashMap::<&str, usize>::with_capacity_and_hasher(est, Default::default()), Vec::new());
  let mut diag = |line, kind, message| diagnostics.push(EnvParseDiagnostic { file: file.map(str::to_string), line, kind, message });
  let skip_to_eol = |p: &mut usize| {
    if let Some(rel) = sb[*p..].iter().position(|&c| c == b'\n') {
      *p += rel;
    } else {
      *p = sb.len();
    }
  };
  while pos < sb.len() {
    while pos < sb.len() {
      match sb[pos] {
        b' ' | b'\t' => pos += 1,
        b'\n' => {
          line += 1;
          pos += 1;
        }
        _ => break,
      }
    }
    if pos >= sb.len() {
      break;
    }
    if sb[pos] == b'#' {
      skip_to_eol(&mut pos);
      continue;
    }
    let entry_line = line;
    if sb[pos..].starts_with(b"export") && sb.get(pos + 6).is_some_and(|&c| c == b' ' || c == b'\t') {
      pos += 7;
      while pos < sb.len() && matches!(sb[pos], b' ' | b'\t') {
        pos += 1;
      }
    }
    let sep_rel = sb[pos..].iter().position(|&c| matches!(c, b'=' | b':' | b'\n'));
    let Some(rel) = sep_rel.filter(|&r| sb[pos + r] != b'\n') else {
      diag(entry_line, EnvParseDiagnosticKind::MissingSeparator, "missing '=' or ':' separator".into());
      skip_to_eol(&mut pos);
      continue;
    };
    let key = s[pos..pos + rel].trim();
    pos += rel + 1;
    while pos < sb.len() && matches!(sb[pos], b' ' | b'\t') {
      pos += 1;
    }
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) {
      diag(entry_line, EnvParseDiagnosticKind::InvalidKey, if key.is_empty() { "empty environment variable key".into() } else { format!("invalid environment variable key '{key}'") });
      skip_to_eol(&mut pos);
      continue;
    }
    let value = if pos >= sb.len() || sb[pos] == b'\n' {
      String::new()
    } else if matches!(sb[pos], b'"' | b'\'' | b'`') {
      let quote_byte = sb[pos];
      let quote = quote_byte as char;
      pos += 1;
      let inner_start = pos;
      let mut val = String::new();
      let mut closed = false;
      let mut lit_start = pos;
      let mut has_escapes = false;
      while pos < sb.len() {
        let b = sb[pos];
        if quote_byte == b'"' && b == b'\\' && pos + 1 < sb.len() {
          has_escapes = true;
          if lit_start < pos {
            val.push_str(&s[lit_start..pos]);
          }
          if let Some(next_ch) = s[pos + 1..].chars().next() {
            line += usize::from(next_ch == '\n');
            match next_ch {
              'n' => val.push('\n'),
              'r' => val.push('\r'),
              't' => val.push('\t'),
              '"' | '\\' => val.push(next_ch),
              o => {
                val.push('\\');
                val.push(o);
              }
            }
            pos += 1 + next_ch.len_utf8();
            lit_start = pos;
          } else {
            pos += 1;
          }
        } else if b == quote_byte {
          if !has_escapes {
            val = s[inner_start..pos].to_owned();
          } else if lit_start < pos {
            val.push_str(&s[lit_start..pos]);
          }
          pos += 1;
          closed = true;
          break;
        } else {
          if b == b'\n' {
            line += 1;
          }
          pos += 1;
        }
      }
      if !closed {
        if !has_escapes {
          val = s[inner_start..].to_owned();
        } else if lit_start < sb.len() {
          val.push_str(&s[lit_start..]);
        }
        diag(entry_line, EnvParseDiagnosticKind::UnclosedQuote, format!("unclosed {quote} quote"));
      }
      skip_to_eol(&mut pos);
      val
    } else {
      let val_start = pos;
      let mut stop = sb.len();
      let mut eol = sb.len();
      let mut i = pos;
      while i < sb.len() {
        match sb[i] {
          b'\n' => {
            if stop == sb.len() {
              stop = i;
            }
            eol = i;
            break;
          }
          b'#' if stop == sb.len() => {
            stop = i;
          }
          _ => {}
        }
        i += 1;
      }
      let val = s[val_start..stop].trim().to_owned();
      pos = eol;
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
  raw: FxHashMap<&'a str, &'a str>,
  memo_idx: FxHashMap<&'a str, usize>,
  memo_vals: Vec<(&'a str, String)>,
  active: FxHashSet<&'a str>,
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
  fn cap_and_account(&mut self, mut val: String) -> String {
    let rem = MAX_TOTAL_EXPANDED_BYTES.saturating_sub(self.total_bytes);
    if val.len() > rem {
      val.truncate(val.floor_char_boundary(rem));
    }
    self.total_bytes = self.total_bytes.saturating_add(val.len()).min(MAX_TOTAL_EXPANDED_BYTES);
    val
  }
  fn memoize(&mut self, key: &'a str, val: String) -> Result<usize, String> {
    let val = self.cap_and_account(val);
    if self.memo_vals.len() < MAX_EXPANDED_ENTRIES {
      let idx = self.memo_vals.len();
      self.memo_vals.push((key, val));
      self.memo_idx.insert(key, idx);
      Ok(idx)
    } else {
      Err(val)
    }
  }
  fn eval(&mut self, key: &'a str, raw: &'a str, depth: usize, cap: usize) -> (String, bool) {
    if !raw.as_bytes().contains(&b'$') {
      let mut out = String::with_capacity(raw.len().min(cap));
      push_str_capped(&mut out, raw, Some(cap));
      return (out, false);
    }
    self.active.insert(key);
    let (saved_cap, saved_tainted) = (std::mem::replace(&mut self.cap, cap), std::mem::replace(&mut self.tainted, false));
    let mut out = String::with_capacity(raw.len().min(cap));
    expand_template(raw, &mut out, depth, self);
    let child_tainted = self.tainted;
    (self.cap, self.tainted) = (saved_cap, saved_tainted || child_tainted);
    self.active.remove(key);
    (out, child_tainted)
  }
  fn lookup_ref(&mut self, name: &str, depth: usize) -> Option<Cow<'_, str>> {
    if let Some(val) = self.process_env.get(name) {
      return Some(Cow::Borrowed(val.as_str()));
    }
    if let Some(&idx) = self.memo_idx.get(name) {
      return Some(Cow::Borrowed(self.memo_vals[idx].1.as_str()));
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
      let out = self.cap_and_account(out);
      Some(Cow::Owned(out))
    } else {
      match self.memoize(key_ref, out) {
        Ok(idx) => Some(Cow::Borrowed(self.memo_vals[idx].1.as_str())),
        Err(val) => Some(Cow::Owned(val)),
      }
    }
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
      let max_b = self.max_bytes();
      let fb = match self.lookup_ref(&expr[..pos], depth) {
        Some(v) => match op {
          ":-" if !v.is_empty() => return Some(push_str_capped(out, &v, max_b)),
          "-" => return Some(push_str_capped(out, &v, max_b)),
          ":+" => !v.is_empty(),
          ":-" | "+" => true,
          _ => false,
        },
        None => matches!(op, ":-" | "-"),
      };
      fb && expand_template(&expr[pos + op.len()..], out, depth + 1, self)
    } else {
      let max_b = self.max_bytes();
      self.lookup_ref(expr, depth).is_some_and(|v| push_str_capped(out, &v, max_b))
    })
  }
  fn resolve_unbraced(&mut self, name: &str, out: &mut String, depth: usize) -> bool {
    let max_b = self.max_bytes();
    self.lookup_ref(name, depth).is_some_and(|v| push_str_capped(out, &v, max_b))
  }
}
pub fn expand_env(parsed: &[(String, String)], process_env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
  if parsed.is_empty() {
    return process_env.clone();
  }
  let cap_entries = parsed.len().min(MAX_EXPANDED_ENTRIES);
  let mut raw_map = FxHashMap::with_capacity_and_hasher(parsed.len(), Default::default());
  for (k, v) in parsed {
    raw_map.insert(k.as_str(), v.as_str());
  }
  let mut exp = EnvExpander {
    process_env,
    raw: raw_map,
    memo_idx: FxHashMap::with_capacity_and_hasher(cap_entries, Default::default()),
    memo_vals: Vec::with_capacity(cap_entries),
    active: FxHashSet::default(),
    rem_steps: MAX_EXPANSION_STEPS,
    total_rem_steps: MAX_TOTAL_EXPANSION_STEPS,
    total_bytes: 0,
    cap: MAX_EXPANDED_VALUE_BYTES,
    tainted: false,
  };
  let mut extra = Vec::new();
  for (key, _) in parsed {
    let k = key.as_str();
    if exp.memo_vals.len() >= MAX_EXPANDED_ENTRIES {
      break;
    }
    if process_env.contains_key(k) || exp.memo_idx.contains_key(k) {
      continue;
    }
    let cap = exp.value_cap();
    if cap == 0 {
      let _ = exp.memoize(k, String::new());
      continue;
    }
    let raw_v = exp.raw.get(k).copied().unwrap_or("");
    if !raw_v.as_bytes().contains(&b'$') {
      let mut out = String::with_capacity(raw_v.len().min(cap));
      push_str_capped(&mut out, raw_v, Some(cap));
      let _ = exp.memoize(k, out);
      continue;
    }
    exp.rem_steps = MAX_EXPANSION_STEPS.min(exp.total_rem_steps);
    let (out, _) = exp.eval(k, raw_v, 0, cap);
    if let Err(val) = exp.memoize(k, out) {
      extra.push((k, val));
    }
  }
  let mut env = process_env.clone();
  for (k, v) in exp.memo_vals.into_iter().chain(extra) {
    env.insert(k.to_string(), v);
  }
  env
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn resolve_effective_mode(opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> String {
  effective_mode_str(opts.mode.as_deref(), penv).to_string()
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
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
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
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
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
struct ExplicitCliEnvReader(std::path::PathBuf);
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl FileReader for ExplicitCliEnvReader {
  fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
    ensure(!(path.as_bytes().contains(&0)), || EnvError::Config(format!("{path}: path contains NUL byte")))?;
    let full = cordis_fs::resolve_relative_path(&self.0, path);
    read_bounded_regular_file(&full, &full, DEFAULT_MAX_ENV_FILE_BYTES)
  }
}
pub fn extract_process_env(loaded: &LoadedEnv) -> BTreeMap<String, String> {
  loaded.env.as_map().iter().filter(|(k, _)| loaded.sources.get(*k) == Some(&EnvValueSource::ProcessEnv)).map(|(k, v)| (k.clone(), v.clone())).collect()
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn resolve_base_process_env(process_env: Option<&BTreeMap<String, String>>, cli_env: Option<&CliEnvResult>) -> BTreeMap<String, String> {
  if let Some(penv) = process_env {
    penv.clone()
  } else if let Some(env) = cli_env {
    extract_process_env(&env.loaded)
  } else {
    std::env::vars().collect()
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn load_cli_env_for_config(config_path: &str, opts: &EnvLoadOptions, penv: Option<&BTreeMap<String, String>>) -> Result<CliEnvResult, EnvError> {
  let owned;
  let env = match penv {
    Some(m) => m,
    None => {
      owned = std::env::vars().collect();
      &owned
    }
  };
  let base_dir = resolve_env_base_dir(config_path);
  if !opts.env_files.is_empty() { load_cli_env_with_reader(&ExplicitCliEnvReader(base_dir), env, opts) } else { load_cli_env_with_reader(&FsFileReader::new(base_dir), env, opts) }
}
#[cfg(feature = "runtime")]
/// Returns `true` if `key` is an invalid or security-sensitive environment variable name.
pub fn is_dangerous_env_key(key: &str) -> bool {
  if key.bytes().any(|b| b == b'=' || b == 0) {
    return true;
  }
  let t = key.trim();
  if t.is_empty() {
    return true;
  }
  let tb = t.as_bytes();
  let mut buf = [0u8; 32];
  let n = tb.len().min(32);
  for i in 0..n {
    buf[i] = tb[i].to_ascii_uppercase();
  }
  let up = &buf[..n];
  let prefix_match = match up[0] {
    b'L' => up.starts_with(b"LD_"),
    b'D' => up.starts_with(b"DYLD_"),
    b'R' => up.starts_with(b"RUSTC") || up.starts_with(b"RUSTDOC"),
    b'C' => {
      up.len() >= 10
        && up.starts_with(b"CARGO_")
        && matches!(
          &up[6..],
          r if r.starts_with(b"BUILD_")
            || r.starts_with(b"TARGET_")
            || r.starts_with(b"ENV_")
            || r.starts_with(b"REGISTRIES_")
            || r.starts_with(b"HTTP_")
            || r.starts_with(b"NET_")
            || r.starts_with(b"ALIAS_")
            || r.starts_with(b"PROFILE_")
            || r.starts_with(b"UNSTABLE_")
            || r.starts_with(b"CONFIG_")
            || r.starts_with(b"INSTALL_")
        )
    }
    _ => false,
  };
  if prefix_match {
    return true;
  }
  if tb.len() > 32 || !t.is_ascii() {
    return false;
  }
  matches!(
    up,
    b"PATH"
      | b"IFS"
      | b"ENV"
      | b"BASH_ENV"
      | b"ZDOTDIR"
      | b"GCONV_PATH"
      | b"LOCPATH"
      | b"HOSTALIASES"
      | b"RESOLV_HOST_CONF"
      | b"TMPDIR"
      | b"WASI_SDK_PATH"
      | b"RUSTFLAGS"
      | b"RUSTUP_TOOLCHAIN"
      | b"CARGO"
      | b"CARGO_ENCODED_RUSTFLAGS"
      | b"CARGO_HOME"
      | b"SSL_CERT_FILE"
      | b"SSL_CERT_DIR"
      | b"CURL_CA_BUNDLE"
      | b"REQUESTS_CA_BUNDLE"
      | b"NODE_EXTRA_CA_CERTS"
      | b"PYTHONPATH"
      | b"PYTHONSTARTUP"
      | b"PYTHONUSERBASE"
      | b"NODE_OPTIONS"
      | b"NODE_PATH"
      | b"GOFLAGS"
      | b"GOENV"
      | b"GOPATH"
      | b"GOCACHE"
      | b"CC"
      | b"CXX"
  )
}
#[cfg(feature = "runtime")]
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
#[cfg(feature = "runtime")]
pub fn format_env_parse_warning(d: &EnvParseDiagnostic) -> String {
  let loc = d.file.as_deref().map_or_else(|| format!("at line {}", d.line), |f| format!("in {f}:{}", d.line));
  format!("cordis warning: .env parse issue {loc} ({}): {}", d.kind, d.message)
}
#[cfg(feature = "runtime")]
pub fn report_env_parse_warnings(diagnostics: &[EnvParseDiagnostic]) {
  for d in diagnostics {
    eprintln!("{}", format_env_parse_warning(d));
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn build_env_config(opts: &EnvLoadOptions) -> EnvConfig {
  EnvConfig { mode: opts.mode.clone(), env_file_path: opts.env_files.clone(), ..EnvConfig::default() }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn resolve_env_base_dir(config_path: &str) -> std::path::PathBuf {
  cordis_fs::non_empty_parent(std::path::Path::new(config_path)).map_or_else(|| std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")), std::path::Path::to_path_buf)
}

use crate::ensure;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use cordis_fs::{CapDir, has_traversal_or_abs, is_symlink_io_error, open_dir_leaf_nofollow, read_bounded_string_display, read_bounded_string_in_dir};
use cordis_integrity::FxHashMap;
use serde::{Deserialize, Serialize};
use std::{
  borrow::Cow,
  collections::{BTreeMap, HashMap},
  fmt,
};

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
fn effective_mode_str<'a>(mode: Option<&'a str>, process_env: &'a BTreeMap<String, String>) -> &'a str {
  mode.map(str::trim).filter(|m| !m.is_empty()).or_else(|| process_env.get("CORDIS_ENV").map(|m| m.trim()).filter(|m| !m.is_empty())).unwrap_or("development")
}
pub fn extract_process_env(loaded: &LoadedEnv) -> BTreeMap<String, String> {
  loaded.env.as_map().iter().filter(|(k, _)| loaded.sources.get(*k) == Some(&EnvValueSource::ProcessEnv)).map(|(k, v)| (k.clone(), v.clone())).collect()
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
  if let Some(close) = scan(b, open + 2, esc_bs, |_, is_open| {
    if is_open {
      depth += 1;
      false
    } else {
      depth -= 1;
      depth == 0
    }
  }) {
    return Some(close);
  }
  let (mut st, mut map) = (vec![open], FxHashMap::default());
  scan(b, open + 2, esc_bs, |pos, is_open| {
    if is_open {
      st.push(pos);
    } else if let Some(o) = st.pop() {
      map.insert(o, pos);
    }
    false
  });
  *bmap = Some(map);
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
      let Some(rel) = b[i + 1..].iter().position(|&c| c == b'$') else { break };
      let next = i + 1 + rel;
      i = if esc_bs && b[next - 1] == b'\\' { next - 1 } else { next };
    } else if esc_dd && b.get(i + 1..i + 3) == Some(b"${".as_slice()) {
      if flush(out, lit, i) || push_str_capped(out, "${", cap) {
        return true;
      }
      (i, lit) = (i + 3, i + 3);
    } else if b.get(i + 1) == Some(&b'{') {
      let Some(close) = match_brace(b, i, esc_bs, &mut bmap) else {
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
      let end = (i + 2..b.len()).find(|&k| !b[k].is_ascii_alphanumeric() && b[k] != b'_').unwrap_or(b.len());
      if flush(out, lit, i) || hooks.resolve_unbraced(&input[i + 1..end], out, depth) {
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
  if b.len() < 4 {
    return false;
  }
  for i in 0..=b.len() - 4 {
    let rest = &b[i + 1..];
    let matched = match b[i] | 0x20 {
      b'a' => match rest[0] | 0x20 {
        b'u' => rest_ci(&rest[1..], b"th"),
        b'p' => rest_ci(&rest[1..], b"i_key"),
        b'c' => rest_ci(&rest[1..], b"cess_key"),
        _ => false,
      },
      b'c' => rest_ci(rest, b"redential"),
      b'e' => rest_ci(rest, b"ncryption_key"),
      b'p' => match rest[0] | 0x20 {
        b'a' => rest_ci(&rest[1..], b"sswd") || rest_ci(&rest[1..], b"ssword"),
        b'r' => rest_ci(&rest[1..], b"ivate"),
        _ => false,
      },
      b's' => match rest[0] | 0x20 {
        b'e' => rest_ci(&rest[1..], b"cret"),
        b'i' => rest_ci(&rest[1..], b"gning_key"),
        _ => false,
      },
      b't' => rest_ci(rest, b"oken"),
      _ => false,
    };
    if matched {
      return true;
    }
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
impl fmt::Display for EnvParseDiagnosticKind {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::MissingSeparator => "missing separator",
      Self::InvalidKey => "invalid key",
      Self::UnclosedQuote => "unclosed quote",
    })
  }
}
impl fmt::Display for EnvParseDiagnostic {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match &self.file {
      Some(file) => write!(f, "{file}:{} ({}): {}", self.line, self.kind, self.message),
      None => write!(f, "line {} ({}): {}", self.line, self.kind, self.message),
    }
  }
}
pub fn parse_dotenv_with_diagnostics(src: &str, file: Option<&str>) -> ParsedDotenv {
  let norm = if src.as_bytes().contains(&b'\r') { Cow::Owned(src.replace("\r\n", "\n").replace('\r', "\n")) } else { Cow::Borrowed(src) };
  let (s, sb) = (norm.as_ref(), norm.as_bytes());
  let (mut pos, mut line) = (0usize, 1usize);
  let est = (sb.len() / 32).clamp(8, 1024);
  let (mut entries, mut by_key, mut diagnostics) = (Vec::<ParsedEnvEntry>::with_capacity(est), FxHashMap::<&str, usize>::with_capacity_and_hasher(est, Default::default()), Vec::new());
  let mut diag = |line, kind, message| diagnostics.push(EnvParseDiagnostic { file: file.map(str::to_string), line, kind, message });
  let skip_to_eol = |p: &mut usize| *p = sb[*p..].iter().position(|&c| c == b'\n').map_or(sb.len(), |r| *p + r);
  while pos < sb.len() {
    while pos < sb.len() {
      match sb[pos] {
        b' ' | b'\t' => pos += 1,
        b'\n' => (line += 1, pos += 1).0,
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
    let Some(rel) = sb[pos..].iter().position(|&c| matches!(c, b'=' | b':' | b'\n')).filter(|&r| sb[pos + r] != b'\n') else {
      diag(entry_line, EnvParseDiagnosticKind::MissingSeparator, "missing '=' or ':' separator".into());
      skip_to_eol(&mut pos);
      continue;
    };
    let mut k_end = pos + rel;
    while k_end > pos && matches!(sb[k_end - 1], b' ' | b'\t') {
      k_end -= 1;
    }
    let key = &s[pos..k_end];
    pos += rel + 1;
    while pos < sb.len() && matches!(sb[pos], b' ' | b'\t') {
      pos += 1;
    }
    if key.is_empty() || !key.as_bytes().iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) {
      diag(entry_line, EnvParseDiagnosticKind::InvalidKey, if key.is_empty() { "empty environment variable key".into() } else { format!("invalid environment variable key '{key}'") });
      skip_to_eol(&mut pos);
      continue;
    }
    let value = if pos >= sb.len() || sb[pos] == b'\n' {
      String::new()
    } else if matches!(sb[pos], b'"' | b'\'' | b'`') {
      let quote_byte = sb[pos];
      pos += 1;
      let (inner_start, mut val, mut closed, mut lit_start, mut has_escapes, is_double) = (pos, String::new(), false, pos, false, quote_byte == b'"');
      while pos < sb.len() {
        let next_rel = if is_double { sb[pos..].iter().position(|&c| c == b'"' || c == b'\\' || c == b'\n') } else { sb[pos..].iter().position(|&c| c == quote_byte || c == b'\n') };
        let Some(rel) = next_rel else {
          pos = sb.len();
          break;
        };
        pos += rel;
        let b = sb[pos];
        if is_double && b == b'\\' && pos + 1 < sb.len() {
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
              o => (val.push('\\'), val.push(o)).0,
            }
            pos += 1 + next_ch.len_utf8();
            lit_start = pos;
          } else {
            pos += 1;
          }
        } else if b == quote_byte {
          closed = true;
          break;
        } else {
          line += usize::from(b == b'\n');
          pos += 1;
        }
      }
      if !has_escapes {
        val = s[inner_start..pos].to_owned();
      } else if lit_start < pos {
        val.push_str(&s[lit_start..pos]);
      }
      if closed {
        pos += 1;
      } else {
        diag(entry_line, EnvParseDiagnosticKind::UnclosedQuote, format!("unclosed {} quote", quote_byte as char));
      }
      skip_to_eol(&mut pos);
      val
    } else {
      let (stop, eol) = match sb[pos..].iter().position(|&c| c == b'\n' || c == b'#') {
        Some(rel) => {
          let stop = pos + rel;
          let eol = if sb[stop] == b'\n' { stop } else { sb[stop + 1..].iter().position(|&c| c == b'\n').map_or(sb.len(), |r| stop + 1 + r) };
          (stop, eol)
        }
        None => (sb.len(), sb.len()),
      };
      let mut v_end = stop;
      while v_end > pos && matches!(sb[v_end - 1], b' ' | b'\t') {
        v_end -= 1;
      }
      let val = if v_end > pos && sb[v_end - 1] >= 0x80 { s[pos..v_end].trim_end().to_owned() } else { s[pos..v_end].to_owned() };
      pos = eol;
      val
    };
    match by_key.entry(key) {
      std::collections::hash_map::Entry::Occupied(e) => {
        let idx = *e.get();
        (entries[idx].value, entries[idx].line) = (value, entry_line);
      }
      std::collections::hash_map::Entry::Vacant(e) => {
        e.insert(entries.len());
        entries.push(ParsedEnvEntry { key: key.to_owned(), value, line: entry_line });
      }
    }
  }
  ParsedDotenv { entries, diagnostics }
}
pub fn parse_dotenv(src: &str) -> Vec<(String, String)> {
  parse_dotenv_with_diagnostics(src, None).entries.into_iter().map(|e| (e.key, e.value)).collect()
}

struct EnvExpander<'a> {
  proc_map: FxHashMap<&'a str, &'a str>,
  raw: FxHashMap<&'a str, &'a str>,
  memo_idx: FxHashMap<&'a str, usize>,
  memo_vals: Vec<(&'a str, String)>,
  active: Vec<&'a str>,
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
      let out = if raw.len() <= cap {
        raw.to_owned()
      } else {
        let mut s = String::with_capacity(cap);
        push_str_capped(&mut s, raw, Some(cap));
        s
      };
      return (out, false);
    }
    self.active.push(key);
    let (saved_cap, saved_tainted) = (std::mem::replace(&mut self.cap, cap), std::mem::replace(&mut self.tainted, false));
    let mut out = String::with_capacity(raw.len().min(cap));
    expand_template(raw, &mut out, depth, self);
    let child_tainted = self.tainted;
    (self.cap, self.tainted) = (saved_cap, saved_tainted || child_tainted);
    self.active.pop();
    (out, child_tainted)
  }
  fn lookup_ref(&mut self, name: &str, depth: usize) -> Option<Cow<'_, str>> {
    if !self.proc_map.is_empty()
      && let Some(&val) = self.proc_map.get(name)
    {
      return Some(Cow::Borrowed(val));
    }
    if let Some(&idx) = self.memo_idx.get(name) {
      return Some(Cow::Borrowed(self.memo_vals[idx].1.as_str()));
    }
    if self.active.contains(&name) {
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
  fn resolve_unbraced(&mut self, name: &str, out: &mut String, depth: usize) -> bool {
    let max_b = self.max_bytes();
    self.lookup_ref(name, depth).is_some_and(|v| push_str_capped(out, &v, max_b))
  }

  fn resolve_braced(&mut self, expr: &str, out: &mut String, depth: usize) -> Option<bool> {
    let b = expr.as_bytes();
    let (mut op, mut scan) = (None, 0);
    while let Some(rel) = b[scan..].iter().position(|&c| matches!(c, b':' | b'-' | b'+')) {
      let i = scan + rel;
      op = match (b[i], b.get(i + 1)) {
        (b':', Some(b'-')) => Some((i, ":-")),
        (b':', Some(b'+')) => Some((i, ":+")),
        (b'-', _) => Some((i, "-")),
        (b'+', _) => Some((i, "+")),
        _ => {
          scan = i + 1;
          continue;
        }
      };
      break;
    }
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
      if !fb {
        false
      } else {
        let rest = &expr[pos + op.len()..];
        if depth + 1 >= MAX_EXPANSION_DEPTH || rest.as_bytes().iter().any(|&c| c == b'$' || c == b'\\') { expand_template(rest, out, depth + 1, self) } else { push_str_capped(out, rest, max_b) }
      }
    } else {
      let max_b = self.max_bytes();
      self.lookup_ref(expr, depth).is_some_and(|v| push_str_capped(out, &v, max_b))
    })
  }
}
pub fn expand_env(parsed: &[(String, String)], process_env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
  if parsed.is_empty() {
    return process_env.clone();
  }
  let cap_entries = parsed.len().min(MAX_EXPANDED_ENTRIES);
  let mut raw: FxHashMap<&str, &str> = FxHashMap::with_capacity_and_hasher(parsed.len(), Default::default());
  raw.extend(parsed.iter().map(|(k, v)| (k.as_str(), v.as_str())));
  let proc_map: FxHashMap<&str, &str> = if process_env.is_empty() {
    FxHashMap::default()
  } else {
    let mut m = FxHashMap::with_capacity_and_hasher(process_env.len(), Default::default());
    m.extend(process_env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    m
  };
  let mut exp = EnvExpander {
    proc_map,
    raw,
    memo_idx: FxHashMap::with_capacity_and_hasher(cap_entries, Default::default()),
    memo_vals: Vec::with_capacity(cap_entries),
    active: Vec::with_capacity(8),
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
    if (!exp.proc_map.is_empty() && exp.proc_map.contains_key(k)) || exp.memo_idx.contains_key(k) {
      continue;
    }
    let cap = exp.value_cap();
    if cap == 0 {
      let _ = exp.memoize(k, String::new());
      continue;
    }
    let raw_v = exp.raw.get(k).copied().unwrap_or("");
    exp.rem_steps = MAX_EXPANSION_STEPS.min(exp.total_rem_steps);
    let (out, _) = exp.eval(k, raw_v, 0, cap);
    if let Err(val) = exp.memoize(k, out) {
      extra.push((k, val));
    }
  }
  let mut env = process_env.clone();
  exp.memo_vals.into_iter().chain(extra).for_each(|(k, v)| _ = env.insert(k.to_string(), v));
  env
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod rt_fs {
  use super::*;
  #[derive(Debug, Clone)]
  pub struct FsFileReader {
    base_dir: std::path::PathBuf,
    anchor: Option<std::sync::Arc<CapDir>>,
  }

  impl FsFileReader {
    pub fn new(base_dir: impl Into<std::path::PathBuf>) -> Self {
      let base_dir = base_dir.into();
      let anchor = open_dir_leaf_nofollow(&base_dir).ok().map(std::sync::Arc::new);
      Self { base_dir, anchor }
    }
  }
  pub fn read_bounded_regular_file(target: &std::path::Path, display_path: &std::path::Path, max_bytes: usize) -> Result<String, EnvError> {
    read_bounded_string_display(target, display_path, max_bytes).map_err(|e| map_env_io(e, display_path))
  }
  pub fn resolve_effective_mode(opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> String {
    effective_mode_str(opts.mode.as_deref(), penv).to_string()
  }
  pub fn resolve_base_process_env(process_env: Option<&BTreeMap<String, String>>, cli_env: Option<&CliEnvResult>) -> BTreeMap<String, String> {
    process_env.cloned().or_else(|| cli_env.map(|e| extract_process_env(&e.loaded))).unwrap_or_else(|| std::env::vars().collect())
  }
  fn build_env_config(opts: &EnvLoadOptions) -> EnvConfig {
    EnvConfig { mode: opts.mode.clone(), env_file_path: opts.env_files.clone(), ..EnvConfig::default() }
  }
  impl FileReader for ExplicitCliEnvReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
      ensure(!path.as_bytes().contains(&0), || EnvError::Config(format!("{path}: path contains NUL byte")))?;
      let full = cordis_fs::resolve_relative_path(&self.0, path);
      read_bounded_regular_file(&full, &full, DEFAULT_MAX_ENV_FILE_BYTES)
    }
  }

  fn map_env_io(e: std::io::Error, p: &std::path::Path) -> EnvError {
    let d = p.display();
    match e.kind() {
      std::io::ErrorKind::NotFound => EnvError::NotFound(d.to_string()),
      std::io::ErrorKind::PermissionDenied => EnvError::PermissionDenied(format!("{d}: {e}")),
      _ => EnvError::Io(if e.to_string().starts_with(&format!("{d}: ")) { e.to_string() } else { format!("{d}: {e}") }),
    }
  }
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
  pub fn load_cli_env_for_config(config_path: &str, opts: &EnvLoadOptions, penv: Option<&BTreeMap<String, String>>) -> Result<CliEnvResult, EnvError> {
    let env = penv.map_or_else(|| Cow::Owned(std::env::vars().collect()), Cow::Borrowed);
    let base_dir =
      cordis_fs::non_empty_parent(std::path::Path::new(config_path)).map_or_else(|| std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")), std::path::Path::to_path_buf);
    if !opts.env_files.is_empty() { load_cli_env_with_reader(&ExplicitCliEnvReader(base_dir), &env, opts) } else { load_cli_env_with_reader(&FsFileReader::new(base_dir), &env, opts) }
  }
  impl FileReader for FsFileReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
      ensure(!path.as_bytes().contains(&0), || EnvError::PermissionDenied(format!("{path}: path contains NUL byte")))?;
      let rel = std::path::Path::new(path);
      ensure(!has_traversal_or_abs(rel), || EnvError::PermissionDenied(format!("{path}: path escapes base directory")))?;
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
  struct ExplicitCliEnvReader(std::path::PathBuf);
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use rt_fs::*;
#[cfg(feature = "runtime")]
mod rt_common {
  use super::*;
  pub fn is_dangerous_env_key(key: &str) -> bool {
    let t = key.trim();
    if key.bytes().any(|b| b == b'=' || b == 0) || t.is_empty() {
      return true;
    }
    let tb = t.as_bytes();
    let (mut buf, n) = ([0u8; 32], tb.len().min(32));
    buf[..n].iter_mut().zip(&tb[..n]).for_each(|(d, s)| *d = s.to_ascii_uppercase());
    let up = &buf[..n];
    let prefix_match = match up[0] {
      b'L' => up.starts_with(b"LD_"),
      b'D' => up.starts_with(b"DYLD_"),
      b'R' => up.starts_with(b"RUSTC") || up.starts_with(b"RUSTDOC"),
      b'C' => {
        const CARGO_PFX: &[&[u8]] = &[b"BUILD_", b"TARGET_", b"ENV_", b"REGISTRIES_", b"HTTP_", b"NET_", b"ALIAS_", b"PROFILE_", b"UNSTABLE_", b"CONFIG_", b"INSTALL_"];
        up.strip_prefix(b"CARGO_").is_some_and(|r| CARGO_PFX.iter().any(|p| r.starts_with(p)))
      }
      _ => false,
    };
    if prefix_match {
      return true;
    }
    if tb.len() > 32 || !t.is_ascii() {
      return false;
    }
    const EXACT: &[&[u8]] = &[
      b"PATH", b"IFS", b"ENV", b"BASH_ENV", b"ZDOTDIR", b"GCONV_PATH", b"LOCPATH", b"HOSTALIASES", b"RESOLV_HOST_CONF", b"TMPDIR", b"WASI_SDK_PATH", b"RUSTFLAGS", b"RUSTUP_TOOLCHAIN", b"CARGO",
      b"CARGO_ENCODED_RUSTFLAGS", b"CARGO_HOME", b"SSL_CERT_FILE", b"SSL_CERT_DIR", b"CURL_CA_BUNDLE", b"REQUESTS_CA_BUNDLE", b"NODE_EXTRA_CA_CERTS", b"PYTHONPATH", b"PYTHONSTARTUP",
      b"PYTHONUSERBASE", b"NODE_OPTIONS", b"NODE_PATH", b"GOFLAGS", b"GOENV", b"GOPATH", b"GOCACHE", b"CC", b"CXX",
    ];
    EXACT.contains(&up)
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
    diagnostics.iter().for_each(|d| eprintln!("{}", format_env_parse_warning(d)));
  }
}
#[cfg(feature = "runtime")]
pub use rt_common::*;

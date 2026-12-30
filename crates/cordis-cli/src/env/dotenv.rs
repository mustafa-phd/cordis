use super::*;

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
  let skip_ws = |p: &mut usize| {
    while *p < sb.len() && matches!(sb[*p], b' ' | b'\t') {
      *p += 1;
    }
  };
  let trim_ws_end = |mut e: usize, start: usize| {
    while e > start && matches!(sb[e - 1], b' ' | b'\t') {
      e -= 1;
    }
    e
  };
  while pos < sb.len() {
    while pos < sb.len() {
      match sb[pos] {
        b' ' | b'\t' => pos += 1,
        b'\n' => (line += 1, pos += 1).0,
        _ => break,
      }
    }
    let false = pos >= sb.len() else { break };
    let false = sb[pos] == b'#' else {
      skip_to_eol(&mut pos);
      continue;
    };
    let entry_line = line;
    if sb[pos..].starts_with(b"export") && sb.get(pos + 6).is_some_and(|&c| c == b' ' || c == b'\t') {
      pos += 7;
      skip_ws(&mut pos);
    }
    let Some(rel) = sb[pos..].iter().position(|&c| matches!(c, b'=' | b':' | b'\n')).filter(|&r| sb[pos + r] != b'\n') else {
      _ = (diag(entry_line, EnvParseDiagnosticKind::MissingSeparator, "missing '=' or ':' separator".into()), skip_to_eol(&mut pos));
      continue;
    };
    let key = &s[pos..trim_ws_end(pos + rel, pos)];
    pos += rel + 1;
    skip_ws(&mut pos);
    if key.is_empty() || !key.as_bytes().iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) {
      _ = (
        diag(entry_line, EnvParseDiagnosticKind::InvalidKey, if key.is_empty() { "empty environment variable key".into() } else { format!("invalid environment variable key '{key}'") }),
        skip_to_eol(&mut pos),
      );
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
          (pos = sb.len());
          break;
        };
        pos += rel;
        let b = sb[pos];
        if is_double && b == b'\\' && pos + 1 < sb.len() {
          _ = (has_escapes = true, (lit_start < pos).then(|| val.push_str(&s[lit_start..pos])));
          if let Some(next_ch) = s[pos + 1..].chars().next() {
            line += usize::from(next_ch == '\n');
            match next_ch {
              'n' => val.push('\n'),
              'r' => val.push('\r'),
              't' => val.push('\t'),
              '"' | '\\' => val.push(next_ch),
              o => _ = (val.push('\\'), val.push(o)),
            }
            _ = (pos += 1 + next_ch.len_utf8(), lit_start = pos);
          } else {
            pos += 1;
          }
        } else if b == quote_byte {
          (closed = true);
          break;
        } else {
          _ = (line += usize::from(b == b'\n'), pos += 1);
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
      (skip_to_eol(&mut pos), val).1
    } else {
      let (stop, eol) = match sb[pos..].iter().position(|&c| c == b'\n' || c == b'#') {
        Some(rel) => {
          let stop = pos + rel;
          (stop, if sb[stop] == b'\n' { stop } else { sb[stop + 1..].iter().position(|&c| c == b'\n').map_or(sb.len(), |r| stop + 1 + r) })
        }
        None => (sb.len(), sb.len()),
      };
      let v_end = trim_ws_end(stop, pos);
      let val = if v_end > pos && sb[v_end - 1] >= 0x80 { s[pos..v_end].trim_end().to_owned() } else { s[pos..v_end].to_owned() };
      (pos = eol, val).1
    };
    match by_key.entry(key) {
      std::collections::hash_map::Entry::Occupied(e) => (entries[*e.get()].value, entries[*e.get()].line) = (value, entry_line),
      std::collections::hash_map::Entry::Vacant(e) => _ = (e.insert(entries.len()), entries.push(ParsedEnvEntry { key: key.to_owned(), value, line: entry_line })),
    }
  }
  ParsedDotenv { entries, diagnostics }
}
pub fn parse_dotenv(src: &str) -> Vec<(String, String)> {
  parse_dotenv_with_diagnostics(src, None).entries.into_iter().map(|e| (e.key, e.value)).collect()
}
struct EnvExpander<'a> {
  case_insensitive: bool,
  proc_map: FxHashMap<Cow<'a, str>, &'a str>,
  raw: FxHashMap<Cow<'a, str>, (&'a str, &'a str)>,
  memo_idx: FxHashMap<Cow<'a, str>, usize>,
  memo_vals: Vec<(&'a str, String)>,
  active: Vec<String>,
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
    (val.len() > rem).then(|| val.truncate(val.floor_char_boundary(rem)));
    (self.total_bytes = self.total_bytes.saturating_add(val.len()).min(MAX_TOTAL_EXPANDED_BYTES), val).1
  }
  fn memoize(&mut self, key: &'a str, val: String) -> Result<usize, String> {
    let val = self.cap_and_account(val);
    let true = self.memo_vals.len() < MAX_EXPANDED_ENTRIES else { return Err(val) };
    let idx = self.memo_vals.len();
    let norm = env_key_norm(key, self.case_insensitive);
    _ = (self.memo_vals.push((key, val)), self.memo_idx.insert(norm, idx));
    Ok(idx)
  }
  fn eval(&mut self, key: &'a str, raw: &'a str, depth: usize, cap: usize) -> (String, bool) {
    let true = raw.as_bytes().contains(&b'$') else {
      return (if raw.len() <= cap { raw.to_owned() } else { raw[..raw.floor_char_boundary(cap)].to_owned() }, false);
    };
    self.active.push(env_key_norm(key, self.case_insensitive).into_owned());
    let (saved_cap, saved_tainted, mut out) = (std::mem::replace(&mut self.cap, cap), std::mem::replace(&mut self.tainted, false), String::with_capacity(raw.len().min(cap)));
    expand_template(raw, &mut out, depth, self);
    let child_tainted = self.tainted;
    _ = ((self.cap, self.tainted) = (saved_cap, saved_tainted || child_tainted), self.active.pop());
    (out, child_tainted)
  }
  fn lookup_ref(&mut self, name: &str, depth: usize) -> Option<Cow<'_, str>> {
    let norm = env_key_norm(name, self.case_insensitive);
    if !self.proc_map.is_empty()
      && let Some(&val) = self.proc_map.get(norm.as_ref())
    {
      return Some(Cow::Borrowed(val));
    }
    if let Some(&idx) = self.memo_idx.get(norm.as_ref()) {
      return Some(Cow::Borrowed(self.memo_vals[idx].1.as_str()));
    }
    let false = self.active.iter().any(|a| a.as_str() == norm.as_ref()) else { return (self.tainted = true, Some(Cow::Borrowed(""))).1 };
    let &(key_ref, raw) = self.raw.get(norm.as_ref())?;
    let cap = self.value_cap();
    let false = (cap == 0 || depth + 1 >= MAX_EXPANSION_DEPTH || self.rem_steps == 0 || self.total_rem_steps == 0) else { return (self.tainted = true, Some(Cow::Borrowed(""))).1 };
    (self.rem_steps, self.total_rem_steps) = (self.rem_steps - 1, self.total_rem_steps - 1);
    let (out, child_tainted) = self.eval(key_ref, raw, depth + 1, cap);
    Some(if child_tainted { Cow::Owned(self.cap_and_account(out)) } else { self.memoize(key_ref, out).map_or_else(Cow::Owned, |i| Cow::Borrowed(self.memo_vals[i].1.as_str())) })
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
    let max_b = self.max_bytes();
    Some(if let Some((pos, op)) = op {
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
      fb && {
        let rest = &expr[pos + op.len()..];
        if depth + 1 >= MAX_EXPANSION_DEPTH || rest.as_bytes().iter().any(|&c| c == b'$' || c == b'\\') { expand_template(rest, out, depth + 1, self) } else { push_str_capped(out, rest, max_b) }
      }
    } else {
      self.lookup_ref(expr, depth).is_some_and(|v| push_str_capped(out, &v, max_b))
    })
  }
}
pub fn expand_env_with_case_sensitivity(parsed: &[(String, String)], process_env: &BTreeMap<String, String>, case_insensitive: bool) -> BTreeMap<String, String> {
  let false = parsed.is_empty() else { return process_env.clone() };
  let cap_entries = parsed.len().min(MAX_EXPANDED_ENTRIES);
  let mut raw: FxHashMap<Cow<'_, str>, (&str, &str)> = FxHashMap::with_capacity_and_hasher(parsed.len(), Default::default());
  raw.extend(parsed.iter().map(|(k, v)| (env_key_norm(k.as_str(), case_insensitive), (k.as_str(), v.as_str()))));
  let mut proc_map: FxHashMap<Cow<'_, str>, &str> = FxHashMap::with_capacity_and_hasher(process_env.len(), Default::default());
  (!process_env.is_empty()).then(|| proc_map.extend(process_env.iter().map(|(k, v)| (env_key_norm(k.as_str(), case_insensitive), v.as_str()))));
  let mut exp = EnvExpander {
    case_insensitive,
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
    let true = exp.memo_vals.len() < MAX_EXPANDED_ENTRIES else { break };
    let norm = env_key_norm(k, case_insensitive);
    let false = ((!exp.proc_map.is_empty() && exp.proc_map.contains_key(norm.as_ref())) || exp.memo_idx.contains_key(norm.as_ref())) else { continue };
    let cap = exp.value_cap();
    let false = cap == 0 else {
      _ = exp.memoize(k, String::new());
      continue;
    };
    let (key_ref, raw_v) = exp.raw.get(norm.as_ref()).copied().unwrap_or((k, ""));
    exp.rem_steps = MAX_EXPANSION_STEPS.min(exp.total_rem_steps);
    let (out, _) = exp.eval(key_ref, raw_v, 0, cap);
    exp.memoize(key_ref, out).err().into_iter().for_each(|val| extra.push((key_ref, val)));
  }
  let mut env = process_env.clone();
  exp.memo_vals.into_iter().chain(extra).for_each(|(k, v)| _ = env.insert(k.to_string(), v));
  env
}
pub fn expand_env(parsed: &[(String, String)], process_env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
  expand_env_with_case_sensitivity(parsed, process_env, ENV_KEYS_CASE_INSENSITIVE)
}

use super::parse_scalar_non_string;
use crate::MAX_EVAL_DEPTH;
#[cfg(feature = "json")]
use crate::config::ConfigValueJson;
use cordis_spec::value::ConfigValue;
use std::fmt::Write as _;

#[cfg(feature = "json")]
pub fn dump_json(value: &ConfigValue) -> String {
  serde_json::to_string_pretty(&ConfigValueJson(value)).unwrap_or_default()
}
#[cfg(feature = "json")]
pub fn dump_json_array(items: &[ConfigValue]) -> String {
  let wrapped: Vec<ConfigValueJson<'_>> = items.iter().map(ConfigValueJson).collect();
  serde_json::to_string_pretty(&wrapped).unwrap_or_default()
}
pub fn dump_yaml(value: &ConfigValue) -> String {
  let est = match value {
    ConfigValue::Array(xs) => (xs.len() * 256).clamp(256, 65_536),
    ConfigValue::Object(es) => (es.len() * 64).clamp(256, 65_536),
    _ => 64,
  };
  let mut out = String::with_capacity(est);
  write_yaml_depth(&mut out, value, 0, 0);
  out.ends_with('\n').then(|| out.pop());
  out
}
#[inline]
pub(crate) fn write_yaml_str(out: &mut String, s: &str) {
  if is_plain_yaml_str(s) { out.push_str(s) } else { write_yaml_quoted(out, s) }
}
fn is_plain_yaml_str(s: &str) -> bool {
  let b = s.as_bytes();
  let (Some(&first), Some(&last)) = (b.first(), b.last()) else { return false };
  let false = (s == "<<"
    || s == "..."
    || s.starts_with("... ")
    || s.starts_with("...\t")
    || first <= 0x20
    || first == 0x7f
    || matches!(first, b'-' | b'?' | b':' | b',' | b'[' | b']' | b'{' | b'}' | b'#' | b'&' | b'*' | b'!' | b'|' | b'>' | b'\'' | b'"' | b'%' | b'@' | b'`')
    || last == b':'
    || last.is_ascii_whitespace())
  else {
    return false;
  };
  let false =
    ((b.len() <= 5 || matches!(first, b'0'..=b'9' | b'+' | b'.' | b'~')) && (parse_scalar_non_string(s, true).is_some() || (matches!(first, b'0'..=b'9' | b'+' | b'.') && s.parse::<f64>().is_ok())))
  else {
    return false;
  };
  let false = ((first >= 0x80 || last >= 0x80) && s.trim() != s) else { return false };
  let mut prev = 0u8;
  let mut has_non_ascii = false;
  for &c in b {
    if c < 0x20 || c == 0x7f || matches!(c, b',' | b'[' | b']' | b'{' | b'}') || (prev == b':' && c == b' ') || (prev == b' ' && c == b'#') {
      return false;
    }
    has_non_ascii |= c >= 0x80;
    prev = c;
  }
  !has_non_ascii || !s.chars().any(char::is_control)
}
fn write_yaml_quoted(out: &mut String, s: &str) {
  out.push('"');
  let mut lit = 0;
  for (i, &c) in s.as_bytes().iter().enumerate() {
    let esc = match c {
      b'"' => "\\\"",
      b'\\' => "\\\\",
      0x08 => "\\b",
      0x0c => "\\f",
      b'\n' => "\\n",
      b'\r' => "\\r",
      b'\t' => "\\t",
      0..=0x1f => {
        _ = (out.push_str(&s[lit..i]), _ = write!(out, "\\u{:04x}", c), lit = i + 1);
        continue;
      }
      _ => continue,
    };
    _ = (out.push_str(&s[lit..i]), out.push_str(esc), lit = i + 1);
  }
  _ = (out.push_str(&s[lit..]), out.push('"'));
}
#[inline]
fn push_indent(out: &mut String, mut n: usize) {
  const SPACES: &str = "                                                                ";
  while n > 0 {
    let k = n.min(SPACES.len());
    _ = (out.push_str(&SPACES[..k]), n -= k);
  }
}
#[inline]
fn push_i64(out: &mut String, n: i64) {
  if n < 0 {
    out.push('-');
  }
  cordis_integrity::ascii::push_u64(out, n.unsigned_abs());
}
fn write_yaml_inline(out: &mut String, v: &ConfigValue) {
  match v {
    ConfigValue::Null => out.push_str("null"),
    ConfigValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
    ConfigValue::Int(i) => push_i64(out, *i),
    ConfigValue::Float(f) if f.is_nan() => out.push_str(".nan"),
    ConfigValue::Float(f) if f.is_infinite() => out.push_str(if f.is_sign_positive() { ".inf" } else { "-.inf" }),
    ConfigValue::Float(f) => {
      let start = out.len();
      _ = write!(out, "{f}");
      (!out[start..].contains(['.', 'e', 'E'])).then(|| out.push_str(".0"));
    }
    ConfigValue::String(s) => write_yaml_str(out, s),
    ConfigValue::Array(_) => out.push_str("[]"),
    ConfigValue::Object(_) => out.push_str("{}"),
  }
}
fn write_yaml_kv(out: &mut String, k: &str, v: &ConfigValue, key_indent: usize, depth: usize) {
  let key_start = out.len();
  write_yaml_str(out, k);
  if out.len() - key_start > 1024 {
    out.insert_str(key_start, "? ");
    out.push('\n');
    push_indent(out, key_indent);
  }
  let child_indent = key_indent + 2;
  if matches!(v, ConfigValue::Array(a) if !a.is_empty()) || matches!(v, ConfigValue::Object(m) if !m.is_empty()) {
    _ = (out.push_str(":\n"), write_yaml_depth(out, v, child_indent, depth + 1));
  } else {
    _ = (out.push_str(": "), write_yaml_inline(out, v), out.push('\n'));
  }
}
fn write_yaml_depth(out: &mut String, val: &ConfigValue, indent: usize, depth: usize) {
  let true = depth <= MAX_EVAL_DEPTH else { return (push_indent(out, indent), out.push_str("null\n")).1 };
  match val {
    ConfigValue::Object(es) if !es.is_empty() => es.iter().for_each(|(k, v)| _ = (push_indent(out, indent), write_yaml_kv(out, k, v, indent, depth))),
    ConfigValue::Array(xs) if !xs.is_empty() => xs.iter().for_each(|item| match item {
      ConfigValue::Object(es) if !es.is_empty() => es.iter().enumerate().for_each(|(i, (k, v))| {
        _ = (push_indent(out, if i == 0 { indent } else { indent + 2 }), (i == 0).then(|| out.push_str("- ")), write_yaml_kv(out, k, v, indent + 2, depth));
      }),
      ConfigValue::Array(a) if !a.is_empty() => _ = (push_indent(out, indent), out.push_str("-\n"), write_yaml_depth(out, item, indent + 2, depth + 1)),
      _ => _ = (push_indent(out, indent), out.push_str("- "), write_yaml_inline(out, item), out.push('\n')),
    }),
    _ => _ = (push_indent(out, indent), write_yaml_inline(out, val), out.push('\n')),
  }
}

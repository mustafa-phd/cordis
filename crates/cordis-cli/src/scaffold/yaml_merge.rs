use super::templates::{BuiltinTemplate, PluginLang, render_plugin_yaml_entry};
use crate::ensure;

fn strip_yaml_line_comment(line: &str) -> &str {
  let bytes = line.as_bytes();
  let (mut i, mut in_single, mut in_double) = (0, false, false);
  while i < bytes.len() {
    let b = bytes[i];
    if in_single {
      if b == b'\'' {
        if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
          i += 2;
          continue;
        }
        in_single = false;
      }
    } else if in_double {
      if b == b'\\' {
        i += 2;
        continue;
      }
      if b == b'"' {
        in_double = false;
      }
    } else {
      match b {
        b'\'' => in_single = true,
        b'"' => in_double = true,
        b'#' if i == 0 || matches!(bytes[i - 1], b' ' | b'\t') => return &line[..i],
        _ => {}
      }
    }
    i += 1;
  }
  line
}

fn find_first_yaml_content_byte(raw: &str) -> Option<(usize, u8)> {
  let mut offset = 0usize;
  for line in raw.split_inclusive('\n') {
    let code = strip_yaml_line_comment(line.trim_end_matches(['\r', '\n']));
    let trimmed = code.trim();
    if !trimmed.is_empty() && trimmed != "---" {
      let lead = code.len() - code.trim_start().len();
      return Some((offset + lead, code.as_bytes()[lead]));
    }
    offset += line.len();
  }
  None
}

fn find_empty_flow_seq_span(raw: &str) -> Option<(usize, usize)> {
  let (open_idx, first) = find_first_yaml_content_byte(raw)?;
  if first != b'[' {
    return None;
  }
  let mut offset = open_idx + 1;
  let rest = &raw[offset..];
  for line in rest.split_inclusive('\n') {
    let code = strip_yaml_line_comment(line.trim_end_matches(['\r', '\n']));
    for (j, b) in code.bytes().enumerate() {
      if b.is_ascii_whitespace() {
        continue;
      }
      return (b == b']').then_some((open_idx, offset + j + 1));
    }
    offset += line.len();
  }
  None
}

fn pick_unique_server_id(items: &[cordis_spec::value::ConfigValue], new_plugin_id: &str) -> String {
  let is_taken = |cand: &str| cand == new_plugin_id || items.iter().any(|it| it.spec_id() == Some(cand));
  if !is_taken("server") {
    return "server".to_owned();
  }
  if !is_taken("http-server") {
    return "http-server".to_owned();
  }
  (2usize..).map(|n| format!("http-server-{n}")).find(|cand| !is_taken(cand)).unwrap_or_else(|| "http-server".to_owned())
}

fn yaml_scalar(s: &str) -> String {
  let mut out = String::with_capacity(s.len() + 2);
  crate::yaml::write_yaml_str(&mut out, s);
  out
}

pub(super) fn render_add_yaml_snippet(tpl: BuiltinTemplate, lang: PluginLang, cargo: &str, wasm_name: &str, rel_dir: &str, items: &[cordis_spec::value::ConfigValue]) -> String {
  let mut out = String::with_capacity(256);
  if tpl == BuiltinTemplate::WasiHttp && !items.iter().any(|it| it.spec_name() == Some("@cordisjs/server")) {
    let server_id = pick_unique_server_id(items, cargo);
    out.push_str(&format!("- id: {server_id}\n  name: \"@cordisjs/server\"\n  config:\n    host: 127.0.0.1\n    port: 5140\n\n"));
  }
  let name_yaml = yaml_scalar(wasm_name);
  let source_yaml = yaml_scalar(rel_dir);
  out.push_str(&render_plugin_yaml_entry(tpl, cargo, &name_yaml, &source_yaml, lang.name(), lang.default_profile()));
  out
}

pub(super) fn merge_plugin_yaml(existing: &str, items: &[cordis_spec::value::ConfigValue], snippet: &str, expected_id: &str, expected_name: &str, expected_source: &str) -> Result<String, String> {
  let updated = if items.is_empty() {
    if let Some((start, end)) = find_empty_flow_seq_span(existing) {
      let before = &existing[..start];
      let after = &existing[end..];
      let mut out = String::with_capacity(existing.len() + snippet.len() + 2);
      out.push_str(before);
      if !before.is_empty() && !before.ends_with('\n') {
        out.push('\n');
      }
      out.push_str(snippet.trim_end_matches('\n'));
      if after.is_empty() {
        out.push('\n');
      } else {
        out.push_str(after);
      }
      out
    } else {
      let mut out = existing.to_owned();
      if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
      }
      out.push_str(snippet);
      out
    }
  } else {
    if find_first_yaml_content_byte(existing).is_some_and(|(_, b)| b == b'[') {
      return Err("cannot append to a non-empty inline flow array in cordis.yml; convert it to block sequence syntax (`- ...`) first".to_owned());
    }
    let mut out = existing.to_owned();
    if !out.is_empty() && !out.ends_with('\n') {
      out.push('\n');
    }
    if !out.ends_with("\n\n") {
      out.push('\n');
    }
    out.push_str(snippet);
    out
  };
  let reparsed = crate::yaml::parse_yaml(&updated);
  if let Some(err) = reparsed.errors.first() {
    return Err(format!("updated cordis.yml failed YAML validation: {err}"));
  }
  let cordis_spec::value::ConfigValue::Array(reparsed_items) = reparsed.value else {
    return Err("updated cordis.yml is not a top-level YAML sequence".to_owned());
  };
  let mut seen_ids = std::collections::HashSet::with_capacity(reparsed_items.len());
  for item in &reparsed_items {
    if let Some(id) = item.spec_id()
      && !seen_ids.insert(id)
    {
      return Err(format!("updated cordis.yml contains duplicate plugin id \"{id}\""));
    }
  }
  let Some(last) = reparsed_items.last() else {
    return Err("updated cordis.yml is empty after appending plugin".to_owned());
  };
  let actual_source = last.as_object_ref().and_then(|o| o.get("source")).and_then(cordis_spec::value::ConfigValue::as_str);
  ensure(last.spec_id() == Some(expected_id) && last.spec_name() == Some(expected_name) && actual_source == Some(expected_source), || {
    "updated cordis.yml failed integrity verification for appended plugin entry".to_owned()
  })?;
  Ok(updated)
}

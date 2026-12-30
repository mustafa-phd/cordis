use super::{CheckReport, CheckStatus, ConfigOutput, DependencyGraphSnapshot, DoctorFixStatus, DoctorReport, InfoReport};
use crate::cli::GraphFormat;
use crate::encode_postcard;
use cordis_integrity::FxHashSet;
#[cfg(feature = "json")]
use serde::Serialize;
use std::fmt::Write as _;

#[cfg(feature = "json")]
pub fn format_report_json<T: Serialize>(r: &T) -> Result<String, serde_json::Error> {
  serde_json::to_string_pretty(r)
}

#[inline]
fn push_quoted_escaped(out: &mut String, s: &str, escape_backslash: bool) {
  if !s.contains('"') && (!escape_backslash || !s.contains('\\')) {
    out.push_str(s);
    return;
  }
  let mut lit = 0;
  for (i, &b) in s.as_bytes().iter().enumerate() {
    if b == b'"' {
      out.push_str(&s[lit..i]);
      out.push_str("\\\"");
      lit = i + 1;
    } else if escape_backslash && b == b'\\' {
      out.push_str(&s[lit..i]);
      out.push_str("\\\\");
      lit = i + 1;
    }
  }
  out.push_str(&s[lit..]);
}

#[inline]
fn push_mermaid_node(out: &mut String, id: &str) {
  if !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
    out.push_str(id);
  } else {
    out.push('"');
    push_quoted_escaped(out, id, true);
    out.push('"');
  }
}

pub fn format_info(r: &InfoReport) -> String {
  let f = if r.features.is_empty() { "(none)".into() } else { r.features.join(", ") };
  let e = if r.env_files_loaded.is_empty() { "(none)".into() } else { r.env_files_loaded.join(", ") };
  format!(
    "Cordis CLI  : v{}\nConfig      : {}\nMode        : {}\nLog Level   : {}\nWASM Policy : {}\nFeatures    : {f}\nEnv Files   : {e}",
    r.version, r.config_path, r.mode, r.log_level, r.wasm_policy
  )
}

pub fn format_dependency_graph(s: &DependencyGraphSnapshot, fmt: GraphFormat) -> Result<ConfigOutput, String> {
  let false = matches!(fmt, GraphFormat::Postcard) else { return encode_postcard(s).map(ConfigOutput::Binary).map_err(|e| e.to_string()) };
  let mut o = String::with_capacity(64 + s.nodes.len() * 32 + s.edges.len() * 48);
  if matches!(fmt, GraphFormat::Dot) {
    o.push_str("digraph cordis {\n");
    for n in &s.nodes {
      o.push_str("  \"");
      push_quoted_escaped(&mut o, n, false);
      o.push_str("\";\n");
    }
    for (a, b) in &s.edges {
      o.push_str("  \"");
      push_quoted_escaped(&mut o, a, false);
      o.push_str("\" -> \"");
      push_quoted_escaped(&mut o, b, false);
      o.push_str("\";\n");
    }
    o.push_str("}\n");
  } else {
    o.push_str("graph TD\n");
    let mut connected: FxHashSet<&str> = FxHashSet::with_capacity_and_hasher(s.nodes.len(), Default::default());
    for (a, b) in &s.edges {
      connected.insert(a.as_str());
      connected.insert(b.as_str());
    }
    for n in &s.nodes {
      if !connected.contains(n.as_str()) {
        o.push_str("  ");
        push_mermaid_node(&mut o, n);
        o.push('\n');
      }
    }
    for (a, b) in &s.edges {
      o.push_str("  ");
      push_mermaid_node(&mut o, a);
      o.push_str(" --> ");
      push_mermaid_node(&mut o, b);
      o.push('\n');
    }
  }
  Ok(ConfigOutput::Text(o))
}

pub fn format_check_report(r: &CheckReport) -> String {
  if r.diagnostics.is_empty() {
    return format!("OK: {} (mode: {})", r.config_path, r.mode);
  }
  let mut o = String::with_capacity(64 + r.config_path.len() + r.mode.len() + r.diagnostics.len() * 64);
  let _ = writeln!(o, "Check report for {} (mode: {})", r.config_path, r.mode);
  for d in &r.diagnostics {
    let _ = match d.path.as_deref() {
      Some(p) => writeln!(o, "  {} [{p}]: {}", d.severity.tag(), d.message),
      None => writeln!(o, "  {}: {}", d.severity.tag(), d.message),
    };
  }
  o
}

pub fn format_doctor_report(r: &DoctorReport) -> String {
  let mut o = String::with_capacity(64 + r.config_path.len() + r.checks.len() * 80 + r.fixes.len() * 80);
  let _ = writeln!(o, "Cordis Doctor ({})", r.config_path);
  for c in &r.checks {
    let _ = writeln!(o, "  [{}] {}: {}", c.status.tag(), c.name, c.message);
    if c.status != CheckStatus::Pass {
      c.fix_hint.as_deref().into_iter().for_each(|h| _ = writeln!(o, "    hint: {h}"));
      c.fix_command.as_deref().into_iter().for_each(|cmd| _ = writeln!(o, "    fix : {cmd}{}", if c.fixable { " (auto-fixable with --fix)" } else { "" }));
    }
  }
  if !r.fixes.is_empty() {
    o.push_str(if r.fixes.iter().all(|f| f.status == DoctorFixStatus::Planned) { "Planned fixes (dry-run):\n" } else { "Fixes:\n" });
    r.fixes.iter().for_each(|f| _ = writeln!(o, "  [{}] {}: {} (`{}`)", f.status.tag(), f.check, f.message, f.command));
  }
  let (p, w, f) = r.counts();
  let _ = write!(o, "Summary: {p} passed, {w} warnings, {f} failed");
  o
}

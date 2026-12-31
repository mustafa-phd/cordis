use super::CommandOutput;
use crate::MAX_WASM_FILE_BYTES;
use crate::cli::InspectOptions;
use crate::read_bounded_bytes;
use crate::wasm_host::{load_confined_sidecar_manifest, load_wasm_manifest_file};
use cordis_package_wasm::{WasmComponentInspection, WasmManifestCapabilityDiff, diff_manifest_capabilities, inspect_wasm_component};
use serde::Serialize;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Inspection report returned by `cordis inspect <wasm>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectOutput {
  pub path: PathBuf,
  #[serde(flatten)]
  pub inspection: WasmComponentInspection,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub manifest_path: Option<PathBuf>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub manifest_diff: Option<WasmManifestCapabilityDiff>,
}

/// Runs read-only inspection on a compiled WebAssembly Component Model binary.
pub fn run_inspect(o: &InspectOptions) -> Result<InspectOutput, String> {
  let wp = PathBuf::from(&o.wasm_path);
  let bytes = read_bounded_bytes(&wp, MAX_WASM_FILE_BYTES).map_err(|e| format!("read wasm {}: {e}", wp.display()))?;
  let inspection = inspect_wasm_component(Some(&wp), &bytes, o.check_link).map_err(|e| format!("invalid WASM component: {e}"))?;
  let (manifest_path, manifest) = match o.manifest_path.as_deref() {
    Some(mp) => (Some(PathBuf::from(mp)), Some(load_wasm_manifest_file(Path::new(mp))?)),
    None => match load_confined_sidecar_manifest(&wp, None)? {
      Some((mp, m)) => (Some(mp), Some(m)),
      None => (None, None),
    },
  };
  let manifest_diff = manifest.as_ref().map(|m| diff_manifest_capabilities(&inspection.inferred_capabilities, m));
  Ok(InspectOutput { path: wp, inspection, manifest_path, manifest_diff })
}

/// Formats an [`InspectOutput`] as concise human-readable text.
pub fn format_inspect_text(out: &InspectOutput) -> String {
  let mut s = String::with_capacity(512);
  let _ = writeln!(s, "WASM Component");
  let _ = writeln!(s, "File      : {}", out.path.display());
  let _ = writeln!(s, "Size      : {} bytes", out.inspection.size_bytes);
  let _ = writeln!(s, "World     : {}", out.inspection.world);
  let _ = writeln!(s, "Digest    : {}", out.inspection.digest.to_hex());

  if out.inspection.imports.is_empty() {
    let _ = writeln!(s, "Imports   : (none)");
  } else {
    let _ = writeln!(s, "Imports ({}):", out.inspection.imports.len());
    for imp in &out.inspection.imports {
      let _ = writeln!(s, "  - {} ({})", imp.name, imp.kind);
    }
  }

  if out.inspection.exports.is_empty() {
    let _ = writeln!(s, "Exports   : (none)");
  } else {
    let _ = writeln!(s, "Exports ({}):", out.inspection.exports.len());
    for exp in &out.inspection.exports {
      let _ = writeln!(s, "  - {} ({})", exp.name, exp.kind);
    }
  }

  if out.inspection.inferred_capabilities.is_empty() {
    let _ = writeln!(s, "Capabilities: (none)");
  } else {
    let _ = writeln!(s, "Inferred Capabilities ({}):", out.inspection.inferred_capabilities.len());
    for cap in &out.inspection.inferred_capabilities {
      let _ = writeln!(s, "  - {} <- {}", cap.capability, cap.imports.join(", "));
    }
  }

  if let Some(ref diff) = out.manifest_diff {
    let mp = out.manifest_path.as_ref().map_or_else(|| "<manifest>".to_owned(), |p| p.display().to_string());
    let _ = writeln!(s, "Manifest  : {} ({})", mp, diff.manifest_name);
    if diff.missing_capabilities.is_empty() && diff.unused_capabilities.is_empty() {
      let _ = writeln!(s, "  [PASS] manifest capabilities match inferred imports");
    } else {
      for cap in &diff.missing_capabilities {
        let _ = writeln!(s, "  [WARN] missing manifest capability: {cap}");
      }
      for cap in &diff.unused_capabilities {
        let _ = writeln!(s, "  [WARN] unused manifest capability: {cap}");
      }
    }
  }

  if let Some(ref link) = out.inspection.link_check {
    if link.ok {
      let _ = writeln!(s, "Link Check: [PASS] compatible with Cordis host linker");
    } else {
      let _ = writeln!(s, "Link Check: [FAIL] {}", link.error.as_deref().unwrap_or("link failed"));
    }
  }

  s
}

/// Formats an [`InspectOutput`] as a WIT-style world summary.
pub fn format_inspect_wit(out: &InspectOutput) -> String {
  let mut s = String::with_capacity(512);
  let _ = writeln!(s, "// file: {}", out.path.display());
  let _ = writeln!(s, "// world: {}", out.inspection.world);
  let _ = writeln!(s, "// blake3: {}", out.inspection.digest.to_hex());
  let _ = writeln!(s, "world inspected {{");
  for imp in &out.inspection.imports {
    let _ = writeln!(s, "  import {}; // {}", imp.name, imp.kind);
  }
  for exp in &out.inspection.exports {
    let _ = writeln!(s, "  export {}; // {}", exp.name, exp.kind);
  }
  let _ = writeln!(s, "}}");
  s
}

/// Renders an [`InspectOutput`] according to `--json`, `--wit`, or default text mode.
pub fn format_inspect_output(out: &InspectOutput, json: bool, wit: bool) -> Result<CommandOutput, String> {
  if json {
    #[cfg(feature = "json")]
    {
      return super::format_report_json(out).map(CommandOutput::Payload).map_err(|e| e.to_string());
    }
    #[cfg(not(feature = "json"))]
    {
      return Err("`cordis inspect --json` requires the `json` feature".to_owned());
    }
  }
  if wit {
    return Ok(CommandOutput::Payload(format_inspect_wit(out)));
  }
  Ok(CommandOutput::Payload(format_inspect_text(out)))
}

/// Runs `cordis inspect` and returns its rendered [`CommandOutput`].
pub fn run_inspect_output(o: &InspectOptions) -> Result<CommandOutput, String> {
  if o.json {
    #[cfg(not(feature = "json"))]
    return Err("`cordis inspect --json` requires the `json` feature".to_owned());
  }
  let out = run_inspect(o)?;
  format_inspect_output(&out, o.json, o.wit)
}

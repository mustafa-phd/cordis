use super::CommandOutput;
#[cfg(feature = "json")]
use crate::MAX_CONFIG_FILE_BYTES;
use crate::cli::ManifestAction;
#[cfg(feature = "json")]
use crate::config::ConfigValueJson;
#[cfg(feature = "json")]
use crate::read_bounded_bytes;
use crate::signing::write_file_atomic;
#[cfg(feature = "json")]
use crate::wasm_host::builtin_config_schema;
use crate::wasm_host::load_wasm_manifest_file;
use crate::{
  CANONICAL_CORDIS_PLUGIN_WIT, CANONICAL_WASI_CLOUD_WIT_FILES, CANONICAL_WASI_CLOUD_WORLD_WIT, CANONICAL_WASI_HTTP_PROXY_WIT, CANONICAL_WASI_HTTP_WIT_FILES, SUPPORTED_WIT_WORLDS, encode_postcard,
};
use cordis_fs::parent_dir_or_dot as base_dir;
#[cfg(feature = "json")]
use cordis_spec::SchemaType;
use serde::Serialize;
use std::path::{Path, PathBuf};

pub fn resolve_wit_contract(version: &str) -> Result<(&'static str, &'static str), String> {
  let t = version.trim();
  match t.strip_prefix(['v', 'V']).unwrap_or(t) {
    "1.0.0" | "1.0" => Ok(("1.0.0", CANONICAL_CORDIS_PLUGIN_WIT)),
    o => Err(format!("unsupported WIT version {o:?} (supported: 1.0.0)")),
  }
}

pub fn resolve_wit_contract_for_world(version: &str, world: &str) -> Result<(&'static str, &'static str), String> {
  let v = version.trim();
  let norm = v.strip_prefix(['v', 'V']).unwrap_or(v);
  match world.trim() {
    "plugin" => resolve_wit_contract(version),
    "wasi-http" => matches!(norm, "0.2.0" | "0.2").then_some(("0.2.0", CANONICAL_WASI_HTTP_PROXY_WIT)).ok_or_else(|| format!("unsupported wasi-http WIT version {norm:?} (supported: 0.2.0)")),
    "wasi-cloud" | "wasi-messaging-handler" => {
      matches!(norm, "0.1.0" | "0.1").then_some(("0.1.0", CANONICAL_WASI_CLOUD_WORLD_WIT)).ok_or_else(|| format!("unsupported {} WIT version {norm:?} (supported: 0.1.0)", world.trim()))
    }
    o => Err(format!("unsupported WIT world {o:?} (expected: {})", SUPPORTED_WIT_WORLDS.join(", "))),
  }
}

pub fn run_wit_for_world(version: &str, world: &str, out_path: Option<&str>) -> Result<String, String> {
  run_wit_for_world_output(version, world, out_path).map(CommandOutput::into_text)
}

pub fn run_wit_for_world_output(version: &str, world: &str, out_path: Option<&str>) -> Result<CommandOutput, String> {
  let (v, content) = resolve_wit_contract_for_world(version, world)?;
  let Some(p) = out_path else { return Ok(CommandOutput::Payload(content.to_string())) };
  let w = world.trim();
  let path = Path::new(p);
  let is_file_target = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("wit")) || path.is_file();
  let multi = match w {
    "wasi-http" => Some(("wasi:http", CANONICAL_WASI_HTTP_WIT_FILES)),
    "wasi-cloud" | "wasi-messaging-handler" => Some(("cordis:wasi-cloud", CANONICAL_WASI_CLOUD_WIT_FILES)),
    _ => None,
  };
  if let Some((pkg, files)) = multi {
    let dir = if is_file_target { base_dir(path) } else { path };
    let mut total_bytes = 0usize;
    for (idx, (rel, body)) in files.iter().enumerate() {
      let target = if idx == 0 && is_file_target { path.to_path_buf() } else { dir.join(rel) };
      write_file_atomic(&target, body.as_bytes(), "WIT")?;
      total_bytes = total_bytes.saturating_add(body.len());
    }
    return Ok(CommandOutput::Status(format!("Wrote {pkg}@{v} WIT contract tree to {} ({} files, {total_bytes} bytes)", dir.display(), files.len())));
  }
  write_file_atomic(path, content.as_bytes(), "WIT")?;
  Ok(CommandOutput::Status(format!("Wrote cordis:plugin@{v} WIT contract to {p} ({} bytes)", content.len())))
}

#[cfg(feature = "json")]
pub fn export_config_json_schema(service: Option<&str>) -> Result<String, String> {
  let (s, t, d) = builtin_config_schema(service)?;
  export_schema_type_json_schema(s, Some(t), Some(d))
}

#[cfg(feature = "json")]
pub fn export_schema_type_json_schema(schema: &SchemaType, title: Option<&str>, description: Option<&str>) -> Result<String, String> {
  let doc = crate::json_schema::to_json_schema(schema, title, description);
  let mut out = serde_json::to_string_pretty(&ConfigValueJson(&doc)).map_err(|e| e.to_string())?;
  out.push('\n');
  Ok(out)
}

pub fn run_schema(service: Option<&str>, out_path: Option<&str>) -> Result<String, String> {
  run_schema_output(service, out_path).map(CommandOutput::into_text)
}

#[cfg(feature = "json")]
pub fn run_schema_for_type(schema: &SchemaType, title: Option<&str>, description: Option<&str>, out_path: Option<&str>) -> Result<String, String> {
  emit_schema_command_output(export_schema_type_json_schema(schema, title, description)?, out_path).map(CommandOutput::into_text)
}

pub fn run_schema_file(schema_path: &str, out_path: Option<&str>) -> Result<String, String> {
  run_schema_file_output(schema_path, out_path).map(CommandOutput::into_text)
}

pub fn run_schema_output(service: Option<&str>, out_path: Option<&str>) -> Result<CommandOutput, String> {
  #[cfg(feature = "json")]
  return emit_schema_command_output(export_config_json_schema(service)?, out_path);
  #[cfg(not(feature = "json"))]
  Err(((service, out_path), "`cordis schema` requires the `json` feature".into()).1)
}

#[cfg(feature = "json")]
fn has_explicit_title(mut schema: &SchemaType) -> bool {
  for _ in 0..128 {
    if schema.meta().and_then(|m| m.title.as_deref()).is_some_and(|t| !t.trim().is_empty()) {
      return true;
    }
    match schema.kind() {
      cordis_spec::schema::SchemaKind::Defs { root, .. } => schema = root,
      _ => return false,
    }
  }
  false
}

pub fn run_schema_file_output(schema_path: &str, out_path: Option<&str>) -> Result<CommandOutput, String> {
  #[cfg(feature = "json")]
  {
    let path = Path::new(schema_path);
    let schema: SchemaType = serde_json::from_slice(&read_bounded_bytes(path, MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read schema {schema_path}: {e}"))?)
      .map_err(|e| format!("invalid SchemaType JSON {schema_path}: {e}"))?;
    let fallback_title = (!has_explicit_title(&schema)).then(|| path.file_stem().and_then(|s| s.to_str())).flatten();
    emit_schema_command_output(export_schema_type_json_schema(&schema, fallback_title, None)?, out_path)
  }
  #[cfg(not(feature = "json"))]
  Err(((schema_path, out_path), "`cordis schema --schema` requires the `json` feature".into()).1)
}

#[cfg(feature = "json")]
fn emit_schema_command_output(schema: String, out_path: Option<&str>) -> Result<CommandOutput, String> {
  let Some(p) = out_path else { return Ok(CommandOutput::Payload(schema)) };
  write_file_atomic(Path::new(p), schema.as_bytes(), "schema")?;
  Ok(CommandOutput::Status(format!("Wrote JSON Schema to {p} ({} bytes)", schema.len())))
}

pub fn run_manifest(action: &ManifestAction) -> Result<String, String> {
  run_manifest_output(action).map(CommandOutput::into_text)
}

fn default_manifest_output_path(input: &Path) -> PathBuf {
  let s = input.to_string_lossy();
  let stem = [".manifest.json", ".manifest.yaml", ".manifest.yml", ".json", ".yaml", ".yml"]
    .into_iter()
    .find_map(|ext| s.len().checked_sub(ext.len()).filter(|&i| s.is_char_boundary(i) && s[i..].eq_ignore_ascii_case(ext)).map(|i| &s[..i]))
    .unwrap_or(&s);
  PathBuf::from(format!("{stem}.manifest.{}", cordis_package_wasm::WASM_MANIFEST_SIDECAR_EXT))
}

fn emit_manifest_json(subcmd: &str, val: &impl Serialize, pretty: bool) -> Result<CommandOutput, String> {
  #[cfg(feature = "json")]
  {
    let _ = subcmd;
    (if pretty { serde_json::to_string_pretty(val) } else { serde_json::to_string(val) }).map(CommandOutput::Payload).map_err(|e| e.to_string())
  }
  #[cfg(not(feature = "json"))]
  {
    let _ = (val, pretty);
    Err(format!("`cordis manifest {subcmd} --json` requires the `json` feature"))
  }
}

pub fn run_manifest_output(action: &ManifestAction) -> Result<CommandOutput, String> {
  match action {
    ManifestAction::Compile { input_path, out_path } => {
      let (ip, m) = (Path::new(input_path), load_wasm_manifest_file(Path::new(input_path))?);
      let b = encode_postcard(&m).map_err(|e| format!("encode manifest: {e}"))?;
      let op = out_path.as_ref().map_or_else(|| default_manifest_output_path(ip), PathBuf::from);
      write_file_atomic(&op, &b, "manifest")?;
      Ok(CommandOutput::Status(format!("Compiled WASM manifest\nInput   : {}\nOutput  : {}\nPlugin  : {}\nSize    : {} bytes", ip.display(), op.display(), m.name, b.len())))
    }
    ManifestAction::Inspect { path, json } => {
      let m = load_wasm_manifest_file(Path::new(path))?;
      if *json { emit_manifest_json("inspect", &m, true) } else { Ok(CommandOutput::Payload(format!("Manifest: {path}\nName    : {}\nInject  : {:?}", m.name, m.inject))) }
    }
    ManifestAction::Validate { path, json } => {
      #[derive(Serialize)]
      struct ManifestValidateJson<'a> {
        path: &'a str,
        name: &'a str,
        valid: bool,
      }
      let m = load_wasm_manifest_file(Path::new(path))?;
      if !*json {
        return Ok(CommandOutput::Status(format!("OK: valid WASM manifest {path} ({})", m.name)));
      }
      emit_manifest_json("validate", &ManifestValidateJson { path, name: &m.name, valid: true }, false)
    }
  }
}

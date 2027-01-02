use crate::cli::StoreAction;
use crate::commands::ConfigOutput;
#[cfg(feature = "json")]
use crate::commands::format_report_json;
use cordis_package_wasm::{BlobStore, KvStore};
use serde::Serialize;
use std::path::{Path, PathBuf};

const MAX_STORE_FILE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Serialize)]
struct KvListOut<'a> {
  store: &'a str,
  bucket: &'a str,
  keys: Vec<String>,
}

#[derive(Serialize)]
struct KvValueOut<'a> {
  store: &'a str,
  bucket: &'a str,
  key: &'a str,
  found: bool,
  #[serde(skip_serializing_if = "Option::is_none")]
  value: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  bytes: Option<usize>,
  #[serde(skip_serializing_if = "Option::is_none")]
  encoding: Option<&'static str>,
}

#[derive(Serialize)]
struct KvMutationOut<'a> {
  store: &'a str,
  bucket: &'a str,
  key: &'a str,
  action: &'static str,
  changed: bool,
  #[serde(skip_serializing_if = "Option::is_none")]
  bytes: Option<usize>,
}

#[derive(Serialize)]
struct BlobListOut<'a> {
  store: &'a str,
  #[serde(skip_serializing_if = "Option::is_none")]
  container: Option<&'a str>,
  items: Vec<String>,
}

#[derive(Serialize)]
struct BlobValueOut<'a> {
  store: &'a str,
  container: &'a str,
  object: &'a str,
  found: bool,
  #[serde(skip_serializing_if = "Option::is_none")]
  value: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  bytes: Option<usize>,
  #[serde(skip_serializing_if = "Option::is_none")]
  encoding: Option<&'static str>,
}

#[derive(Serialize)]
struct BlobMutationOut<'a> {
  store: &'a str,
  container: &'a str,
  #[serde(skip_serializing_if = "Option::is_none")]
  object: Option<&'a str>,
  action: &'static str,
  #[serde(skip_serializing_if = "Option::is_none")]
  bytes: Option<usize>,
}

fn load_kv_snapshot(path: &Path) -> Result<KvStore, String> {
  let kv = KvStore::new();
  if path.exists() {
    let bytes = cordis_fs::read_bounded_bytes(path, MAX_STORE_FILE_BYTES).map_err(|e| format!("failed to read KV snapshot `{}`: {e}", path.display()))?;
    if !bytes.is_empty() {
      kv.import_snapshot(&bytes).map_err(|e| format!("failed to import KV snapshot `{}`: {e}", path.display()))?;
    }
  }
  Ok(kv)
}

fn save_kv_snapshot(path: &Path, kv: &KvStore) -> Result<(), String> {
  if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
    std::fs::create_dir_all(parent).map_err(|e| format!("failed to create directory `{}`: {e}", parent.display()))?;
  }
  let bytes = kv.export_snapshot().map_err(|e| format!("failed to export KV snapshot: {e}"))?;
  crate::signing::write_file_atomic(path, &bytes, "KV snapshot").map_err(|e| format!("failed to write KV snapshot `{}`: {e}", path.display()))
}

fn read_payload_bytes(value: Option<&str>, file: Option<&str>) -> Result<Vec<u8>, String> {
  match (value, file) {
    (Some(_), Some(_)) => Err("cannot provide both inline value and `--file`".into()),
    (Some(v), None) => Ok(v.as_bytes().to_vec()),
    (None, Some(path)) => cordis_fs::read_bounded_bytes(Path::new(path), MAX_STORE_FILE_BYTES).map_err(|e| format!("failed to read input file `{path}`: {e}")),
    (None, None) => Err("missing value (provide positional value or `--file <path>`)".into()),
  }
}

fn emit_json_or<T: Serialize>(json: bool, value: &T, text: impl FnOnce() -> ConfigOutput) -> Result<ConfigOutput, String> {
  #[cfg(feature = "json")]
  if json {
    return format_report_json(value).map(ConfigOutput::Text).map_err(|e| e.to_string());
  }
  #[cfg(not(feature = "json"))]
  if json {
    let _ = value;
    return Err("`cordis store --json` requires the `json` feature".into());
  }
  Ok(text())
}

fn emit_bytes_out(bytes: Vec<u8>, out_path: Option<&str>, json: bool, on_json: impl FnOnce(&[u8]) -> Result<ConfigOutput, String>) -> Result<ConfigOutput, String> {
  if json {
    return on_json(&bytes);
  }
  if let Some(out) = out_path {
    let p = PathBuf::from(out);
    if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
      std::fs::create_dir_all(parent).map_err(|e| format!("failed to create directory `{}`: {e}", parent.display()))?;
    }
    crate::signing::write_file_atomic(&p, &bytes, "store output").map_err(|e| format!("failed to write output `{out}`: {e}"))?;
    return Ok(ConfigOutput::Text(format!("OK: wrote {} bytes to {out}", bytes.len())));
  }
  match String::from_utf8(bytes) {
    Ok(s) => Ok(ConfigOutput::Text(s)),
    Err(e) => Ok(ConfigOutput::Binary(e.into_bytes())),
  }
}

fn encode_value_preview(bytes: &[u8]) -> (String, &'static str) {
  match std::str::from_utf8(bytes) {
    Ok(s) => (s.to_owned(), "utf8"),
    Err(_) => {
      const HEX: &[u8; 16] = b"0123456789abcdef";
      let mut out = String::with_capacity(bytes.len() * 2);
      for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
      }
      (out, "hex")
    }
  }
}

fn list_blob_containers(root: &Path) -> Result<Vec<String>, String> {
  if !root.exists() {
    return Ok(Vec::new());
  }
  let mut containers = Vec::new();
  for entry in std::fs::read_dir(root).map_err(|e| format!("failed to read blob store `{}`: {e}", root.display()))? {
    let entry = entry.map_err(|e| format!("failed to read blob store entry: {e}"))?;
    if entry.file_type().is_ok_and(|ft| ft.is_dir())
      && let Some(name) = entry.file_name().to_str()
      && !name.starts_with('.')
    {
      containers.push(name.to_owned());
    }
  }
  containers.sort();
  Ok(containers)
}

pub fn run_store(action: &StoreAction) -> Result<ConfigOutput, String> {
  match action {
    StoreAction::KvList { store_path, bucket, prefix, json } => {
      let kv = load_kv_snapshot(Path::new(store_path))?;
      let keys = kv.list_keys(bucket, prefix.as_deref());
      let out = KvListOut { store: store_path, bucket, keys };
      emit_json_or(*json, &out, || ConfigOutput::Text(out.keys.join("\n")))
    }
    StoreAction::KvGet { store_path, bucket, key, out_path, json } => {
      let kv = load_kv_snapshot(Path::new(store_path))?;
      let Some(bytes) = kv.get(bucket, key) else {
        if *json {
          let out = KvValueOut { store: store_path, bucket, key, found: false, value: None, bytes: None, encoding: None };
          return emit_json_or(true, &out, || ConfigOutput::Text(String::new()));
        }
        return Err(format!("key `{key}` not found in bucket `{bucket}`"));
      };
      emit_bytes_out(bytes, out_path.as_deref(), *json, |raw| {
        let (value, encoding) = encode_value_preview(raw);
        let out = KvValueOut { store: store_path, bucket, key, found: true, value: Some(value), bytes: Some(raw.len()), encoding: Some(encoding) };
        emit_json_or(true, &out, || ConfigOutput::Text(String::new()))
      })
    }
    StoreAction::KvSet { store_path, bucket, key, value, file, ttl_ms, json } => {
      let payload = read_payload_bytes(value.as_deref(), file.as_deref())?;
      let path = Path::new(store_path);
      let kv = load_kv_snapshot(path)?;
      kv.set(bucket.clone(), key.clone(), payload.clone(), *ttl_ms)?;
      save_kv_snapshot(path, &kv)?;
      let out = KvMutationOut { store: store_path, bucket, key, action: "set", changed: true, bytes: Some(payload.len()) };
      emit_json_or(*json, &out, || ConfigOutput::Text(format!("OK: set `{bucket}/{key}` ({} bytes)", payload.len())))
    }
    StoreAction::KvDelete { store_path, bucket, key, json } => {
      let path = Path::new(store_path);
      let kv = load_kv_snapshot(path)?;
      let removed = kv.delete(bucket, key);
      if removed {
        save_kv_snapshot(path, &kv)?;
      }
      let out = KvMutationOut { store: store_path, bucket, key, action: "delete", changed: removed, bytes: None };
      emit_json_or(*json, &out, || ConfigOutput::Text(if removed { format!("OK: deleted `{bucket}/{key}`") } else { format!("OK: key `{bucket}/{key}` not present") }))
    }
    StoreAction::BlobList { store_dir, container, json } => {
      let root = Path::new(store_dir);
      let items = match container.as_deref() {
        Some(c) => {
          let blob = BlobStore::with_fs(root)?;
          let mut objs = blob.list_objects(c)?;
          objs.sort();
          objs
        }
        None => list_blob_containers(root)?,
      };
      let out = BlobListOut { store: store_dir, container: container.as_deref(), items };
      emit_json_or(*json, &out, || ConfigOutput::Text(out.items.join("\n")))
    }
    StoreAction::BlobGet { store_dir, container, object, out_path, json } => {
      let blob = BlobStore::with_fs(store_dir)?;
      if !blob.container_exists(container)? || !blob.has_object(container, object)? {
        if *json {
          let out = BlobValueOut { store: store_dir, container, object, found: false, value: None, bytes: None, encoding: None };
          return emit_json_or(true, &out, || ConfigOutput::Text(String::new()));
        }
        return Err(format!("object `{object}` not found in container `{container}`"));
      }
      let info = blob.object_info(container, object)?;
      let size = usize::try_from(info.size).map_err(|_| "blob object size exceeds platform usize".to_owned())?;
      if size > MAX_STORE_FILE_BYTES {
        return Err(format!("blob object `{container}/{object}` ({size} bytes) exceeds limit ({MAX_STORE_FILE_BYTES} bytes)"));
      }
      let mut stream = blob.open_read(container, object, 0, info.size)?;
      let mut data = Vec::with_capacity(size);
      while let Some(chunk) = stream.read_chunk(64 * 1024)? {
        if chunk.is_empty() {
          break;
        }
        data.extend_from_slice(&chunk);
      }
      emit_bytes_out(data, out_path.as_deref(), *json, |raw| {
        let (value, encoding) = encode_value_preview(raw);
        let out = BlobValueOut { store: store_dir, container, object, found: true, value: Some(value), bytes: Some(raw.len()), encoding: Some(encoding) };
        emit_json_or(true, &out, || ConfigOutput::Text(String::new()))
      })
    }
    StoreAction::BlobPut { store_dir, container, object, value, file, json } => {
      let payload = read_payload_bytes(value.as_deref(), file.as_deref())?;
      let blob = BlobStore::with_fs(store_dir)?;
      if !blob.container_exists(container)? {
        blob.create_container(container)?;
      }
      let mut writer = blob.begin_write(container, object)?;
      writer.write_chunk(&payload)?;
      writer.finish()?;
      let out = BlobMutationOut { store: store_dir, container, object: Some(object), action: "put", bytes: Some(payload.len()) };
      emit_json_or(*json, &out, || ConfigOutput::Text(format!("OK: put `{container}/{object}` ({} bytes)", payload.len())))
    }
    StoreAction::BlobDelete { store_dir, container, object, json } => {
      let blob = BlobStore::with_fs(store_dir)?;
      match object.as_deref() {
        Some(obj) => blob.delete_object(container, obj)?,
        None => blob.delete_container(container)?,
      }
      let out = BlobMutationOut { store: store_dir, container, object: object.as_deref(), action: "delete", bytes: None };
      emit_json_or(*json, &out, || match object.as_deref() {
        Some(obj) => ConfigOutput::Text(format!("OK: deleted `{container}/{obj}`")),
        None => ConfigOutput::Text(format!("OK: deleted container `{container}`")),
      })
    }
  }
}

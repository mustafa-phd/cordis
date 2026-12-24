use super::{DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, WASM_MANIFEST_SIDECAR_EXT, WasmPluginManifest, inv};
use crate::abi::decode_postcard;
use crate::error::WasmHostError;
use crate::safe_open::{CapDir, SafeOpenOptions, is_symlink_io_error, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow_in_dir};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

fn sidecar_candidates(p: &Path) -> (PathBuf, Option<PathBuf>) {
  let mut os = p.as_os_str().to_os_string();
  os.push(".");
  os.push(WASM_MANIFEST_SIDECAR_EXT);
  let alt = p.file_stem().and_then(|s| s.to_str()).map(|s| p.with_file_name(format!("{s}.manifest.{WASM_MANIFEST_SIDECAR_EXT}")));
  (PathBuf::from(os), alt)
}
pub fn find_wasm_sidecar_manifest(p: &Path) -> Option<PathBuf> {
  let ok = |x: &Path| x.is_file() || std::fs::symlink_metadata(x).is_ok_and(|m| !m.is_dir());
  let (direct, alt) = sidecar_candidates(p);
  if ok(&direct) { Some(direct) } else { alt.filter(|x| ok(x)) }
}
fn read_open_regular_file_bounded(file: std::fs::File, path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
  let io_err = |source| WasmHostError::Io { path: path.to_path_buf(), source };
  let meta = file.metadata().map_err(io_err)?;
  if !meta.is_file() {
    return Err(io_err(io::Error::new(io::ErrorKind::InvalidInput, format!("path {} is not a regular file", path.display()))));
  }
  let len = meta.len();
  if len > max_bytes as u64 {
    return Err(WasmHostError::FileTooLarge { path: path.to_path_buf(), actual_bytes: len, max_bytes });
  }
  let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(max_bytes).min(max_bytes));
  file.take((max_bytes as u64).saturating_add(1)).read_to_end(&mut buf).map_err(io_err)?;
  if buf.len() > max_bytes {
    return Err(WasmHostError::FileTooLarge { path: path.to_path_buf(), actual_bytes: buf.len() as u64, max_bytes });
  }
  Ok(buf)
}
pub fn read_regular_file_relative_bounded_io(anchor: &CapDir, rel: &Path, display_path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
  let file = open_file_nofollow_in_dir(anchor, rel, SafeOpenOptions::read_only()).map_err(|source| WasmHostError::Io { path: display_path.to_path_buf(), source })?;
  read_open_regular_file_bounded(file, display_path, max_bytes)
}
pub fn read_regular_file_bounded_io(path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
  let file = open_file_leaf_nofollow(path, SafeOpenOptions::read_only()).map_err(|source| WasmHostError::Io { path: path.to_path_buf(), source })?;
  read_open_regular_file_bounded(file, path, max_bytes)
}
fn decode_and_validate_sidecar(bytes: &[u8], path: &Path) -> Result<WasmPluginManifest, WasmHostError> {
  let manifest: WasmPluginManifest = decode_postcard(bytes).map_err(|e| inv(format!("failed to decode postcard wasm sidecar manifest {}: {e}", path.display())))?;
  manifest.validate().map_err(|e| inv(format!("invalid wasm sidecar manifest {}: {e}", path.display())))?;
  Ok(manifest)
}
fn load_sidecar_candidates<R>(candidates: impl Iterator<Item = PathBuf>, mut read_one: R) -> Result<Option<(PathBuf, WasmPluginManifest)>, WasmHostError>
where
  R: FnMut(&Path) -> Result<Option<(PathBuf, Vec<u8>)>, WasmHostError>,
{
  for cand in candidates {
    if let Some((display, bytes)) = read_one(&cand)? {
      let manifest = decode_and_validate_sidecar(&bytes, &display)?;
      return Ok(Some((display, manifest)));
    }
  }
  Ok(None)
}

pub fn load_wasm_sidecar_manifest_confined(wasm_path: &Path, base_dir: Option<&Path>, max_bytes: usize) -> Result<Option<(PathBuf, WasmPluginManifest)>, WasmHostError> {
  if let Some(base) = base_dir {
    let anchor = open_dir_nofollow(base).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to open wasm sidecar base directory {}: {e}", base.display())))?;
    let raw_rel = if !wasm_path.is_absolute() {
      wasm_path
    } else {
      wasm_path.strip_prefix(base).map_err(|_| WasmHostError::CapabilityDenied(format!("wasm sidecar path {} escapes base directory {}", wasm_path.display(), base.display())))?
    };
    let rel_wasm = crate::normalize_confined_rel(raw_rel, wasm_path, base, "sidecar", "base directory")?;
    let (direct, alt) = sidecar_candidates(&rel_wasm);
    return load_sidecar_candidates(std::iter::once(direct).chain(alt), |rel_cand| {
      let display = base.join(rel_cand);
      match read_regular_file_relative_bounded_io(&anchor, rel_cand, &display, max_bytes) {
        Ok(bytes) => Ok(Some((display, bytes))),
        Err(WasmHostError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(WasmHostError::Io { source, .. }) if is_symlink_io_error(&source, &anchor, rel_cand) => {
          Err(WasmHostError::CapabilityDenied(format!("symlink rejected for wasm sidecar manifest {} within base directory {}: {source}", display.display(), base.display())))
        }
        Err(WasmHostError::Io { source, .. }) => Err(inv(format!("failed to read wasm sidecar manifest {}: {source}", display.display()))),
        Err(other) => Err(other),
      }
    });
  }
  let (direct, alt) = sidecar_candidates(wasm_path);
  load_sidecar_candidates(std::iter::once(direct).chain(alt), |cand| match std::fs::symlink_metadata(cand) {
    Ok(_) => read_regular_file_bounded_io(cand, max_bytes).map(|b| Some((cand.to_path_buf(), b))).map_err(|e| match e {
      WasmHostError::Io { source, .. } => inv(format!("failed to read wasm sidecar manifest {}: {source}", cand.display())),
      other => other,
    }),
    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
    Err(e) => Err(inv(format!("failed to inspect wasm sidecar manifest {}: {e}", cand.display()))),
  })
}
pub fn load_wasm_sidecar_manifest(wasm_path: &Path) -> Result<Option<(PathBuf, WasmPluginManifest)>, WasmHostError> {
  load_wasm_sidecar_manifest_confined(wasm_path, None, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES)
}

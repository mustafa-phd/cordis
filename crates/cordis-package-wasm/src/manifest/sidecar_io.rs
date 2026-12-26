use super::{DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, WASM_MANIFEST_SIDECAR_EXT, WasmPluginManifest, inv};
use crate::{
  abi::decode_postcard,
  error::WasmHostError,
  safe_open::{CapDir, SafeOpenOptions, is_symlink_io_error, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow_in_dir},
};
use std::{
  io::{self, Read as _},
  path::{Path, PathBuf},
};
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
  bail_if!(!meta.is_file(), Err(io_err(io::Error::new(io::ErrorKind::InvalidInput, format!("path {} is not a regular file", path.display())))));
  let len = meta.len();
  bail_if!(len > max_bytes as u64, Err(WasmHostError::FileTooLarge { path: path.to_path_buf(), actual_bytes: len, max_bytes }));
  let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(max_bytes).min(max_bytes));
  file.take((max_bytes as u64).saturating_add(1)).read_to_end(&mut buf).map_err(io_err)?;
  bail_if!(buf.len() > max_bytes, Err(WasmHostError::FileTooLarge { path: path.to_path_buf(), actual_bytes: buf.len() as u64, max_bytes }));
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
pub fn decode_and_validate_sidecar(bytes: &[u8], path: &Path) -> Result<WasmPluginManifest, WasmHostError> {
  let manifest: WasmPluginManifest = decode_postcard(bytes).map_err(|e| inv(format!("failed to decode postcard wasm sidecar manifest {}: {e}", path.display())))?;
  manifest.validate().map_err(|e| inv(format!("invalid wasm sidecar manifest {}: {e}", path.display())))?;
  Ok(manifest)
}
/// Bounded raw bytes read from a WASM artifact and its optional `.wasm.sig` and sidecar manifest
/// under a single `CapDir` confinement anchor (or leaf-nofollow when unconfined).
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
#[derive(Debug, Clone)]
pub struct ConfinedWasmBundle {
  pub wasm_path: PathBuf,
  pub wasm_bytes: Vec<u8>,
  pub sig_path: Option<PathBuf>,
  pub sig_bytes: Option<Vec<u8>>,
  pub manifest_path: Option<PathBuf>,
  pub manifest_bytes: Option<Vec<u8>>,
}
/// Bounded raw bytes read from a WASM artifact's optional `.wasm.sig` and sidecar manifest
/// under a single `CapDir` confinement anchor (or leaf-nofollow when unconfined), without opening
/// or reading the `.wasm` artifact itself.
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
#[derive(Debug, Clone)]
pub struct ConfinedWasmSidecars {
  pub wasm_path: PathBuf,
  pub sig_path: Option<PathBuf>,
  pub sig_bytes: Option<Vec<u8>>,
  pub manifest_path: Option<PathBuf>,
  pub manifest_bytes: Option<Vec<u8>>,
}
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
fn resolve_rel_within_base(wasm_path: &Path, base: &Path, kind: &str) -> Result<PathBuf, WasmHostError> {
  let raw_rel = if !wasm_path.is_absolute() {
    wasm_path
  } else {
    wasm_path.strip_prefix(base).map_err(|_| WasmHostError::CapabilityDenied(format!("wasm {kind} path {} escapes base directory {}", wasm_path.display(), base.display())))?
  };
  crate::normalize_confined_rel(raw_rel, wasm_path, base, kind, "base directory")
}
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
fn read_optional_confined_file(anchor: &CapDir, rel: &Path, base: &Path, max_bytes: usize, kind: &str) -> Result<Option<(PathBuf, Vec<u8>)>, WasmHostError> {
  let display = base.join(rel);
  match read_regular_file_relative_bounded_io(anchor, rel, &display, max_bytes) {
    Ok(bytes) => Ok(Some((display, bytes))),
    Err(WasmHostError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(None),
    Err(WasmHostError::Io { source, .. }) if is_symlink_io_error(&source, anchor, rel) => {
      Err(WasmHostError::CapabilityDenied(format!("symlink rejected for wasm {kind} {} within base directory {}: {source}", display.display(), base.display())))
    }
    Err(other) => Err(other),
  }
}
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
fn read_first_sidecar_in_anchor(anchor: &CapDir, rel_wasm: &Path, base: &Path, max_bytes: usize) -> Result<Option<(PathBuf, Vec<u8>)>, WasmHostError> {
  let (direct, alt) = sidecar_candidates(rel_wasm);
  for rel_cand in std::iter::once(direct).chain(alt) {
    match read_optional_confined_file(anchor, &rel_cand, base, max_bytes, "sidecar manifest") {
      Ok(Some(found)) => return Ok(Some(found)),
      Ok(None) => continue,
      Err(WasmHostError::Io { path, source }) => return Err(inv(format!("failed to read wasm sidecar manifest {}: {source}", path.display()))),
      Err(other) => return Err(other),
    }
  }
  Ok(None)
}
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
fn read_first_sidecar_unconfined(wasm_path: &Path, max_bytes: usize) -> Result<Option<(PathBuf, Vec<u8>)>, WasmHostError> {
  let (direct, alt) = sidecar_candidates(wasm_path);
  for cand in std::iter::once(direct).chain(alt) {
    match read_regular_file_bounded_io(&cand, max_bytes) {
      Ok(bytes) => return Ok(Some((cand, bytes))),
      Err(WasmHostError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => continue,
      Err(WasmHostError::Io { source, .. }) => return Err(inv(format!("failed to read wasm sidecar manifest {}: {source}", cand.display()))),
      Err(other) => return Err(other),
    }
  }
  Ok(None)
}
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
type RawSidecarTuple = (Option<PathBuf>, Option<Vec<u8>>, Option<PathBuf>, Option<Vec<u8>>);
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
fn read_sidecars_in_anchor(anchor: &CapDir, rel_wasm: &Path, base: &Path, max_sig_bytes: usize, max_manifest_bytes: usize) -> Result<RawSidecarTuple, WasmHostError> {
  let rel_sig = crate::signature::wasm_signature_sidecar_path(rel_wasm);
  let (sig_path, sig_bytes) = read_optional_confined_file(anchor, &rel_sig, base, max_sig_bytes, "signature")?.map_or((None, None), |(p, b)| (Some(p), Some(b)));
  let (manifest_path, manifest_bytes) = read_first_sidecar_in_anchor(anchor, rel_wasm, base, max_manifest_bytes)?.map_or((None, None), |(p, b)| (Some(p), Some(b)));
  Ok((sig_path, sig_bytes, manifest_path, manifest_bytes))
}
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
fn read_sidecars_unconfined(wasm_path: &Path, max_sig_bytes: usize, max_manifest_bytes: usize) -> Result<RawSidecarTuple, WasmHostError> {
  let sig_cand = crate::signature::wasm_signature_sidecar_path(wasm_path);
  let (sig_path, sig_bytes) = match read_regular_file_bounded_io(&sig_cand, max_sig_bytes) {
    Ok(bytes) => (Some(sig_cand), Some(bytes)),
    Err(WasmHostError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => (None, None),
    Err(other) => return Err(other),
  };
  let (manifest_path, manifest_bytes) = read_first_sidecar_unconfined(wasm_path, max_manifest_bytes)?.map_or((None, None), |(p, b)| (Some(p), Some(b)));
  Ok((sig_path, sig_bytes, manifest_path, manifest_bytes))
}
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
fn read_wasm_in_anchor(anchor: &CapDir, rel_wasm: &Path, display_wasm: &Path, base: &Path, max_wasm_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
  match read_regular_file_relative_bounded_io(anchor, rel_wasm, display_wasm, max_wasm_bytes) {
    Ok(bytes) => Ok(bytes),
    Err(WasmHostError::Io { source, .. }) if is_symlink_io_error(&source, anchor, rel_wasm) => {
      Err(WasmHostError::CapabilityDenied(format!("symlink rejected for wasm module {} within base directory {}: {source}", display_wasm.display(), base.display())))
    }
    Err(other) => Err(other),
  }
}
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
fn sidecars_have_signature(sig_bytes: Option<&[u8]>, manifest_path: Option<&Path>, manifest_bytes: Option<&[u8]>, has_preloaded_sig: bool) -> Result<bool, WasmHostError> {
  if has_preloaded_sig || sig_bytes.is_some() {
    return Ok(true);
  }
  match (manifest_path, manifest_bytes) {
    (Some(path), Some(bytes)) => Ok(decode_and_validate_sidecar(bytes, path)?.signature.is_some()),
    _ => Ok(false),
  }
}
/// Reads optional `.wasm.sig` and sidecar manifest bytes for `wasm_path` under a single `CapDir`
/// anchor when `base_dir` is provided (or leaf-nofollow when unconfined), without opening or
/// reading the `.wasm` artifact itself.
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub fn read_confined_wasm_sidecars(wasm_path: &Path, base_dir: Option<&Path>, max_sig_bytes: usize, max_manifest_bytes: usize) -> Result<ConfinedWasmSidecars, WasmHostError> {
  if let Some(base) = base_dir {
    let anchor = open_dir_nofollow(base).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to open wasm base directory {}: {e}", base.display())))?;
    let rel_wasm = resolve_rel_within_base(wasm_path, base, "module")?;
    let display_wasm = base.join(&rel_wasm);
    let (sig_path, sig_bytes, manifest_path, manifest_bytes) = read_sidecars_in_anchor(&anchor, &rel_wasm, base, max_sig_bytes, max_manifest_bytes)?;
    return Ok(ConfinedWasmSidecars { wasm_path: display_wasm, sig_path, sig_bytes, manifest_path, manifest_bytes });
  }
  let (sig_path, sig_bytes, manifest_path, manifest_bytes) = read_sidecars_unconfined(wasm_path, max_sig_bytes, max_manifest_bytes)?;
  Ok(ConfinedWasmSidecars { wasm_path: wasm_path.to_path_buf(), sig_path, sig_bytes, manifest_path, manifest_bytes })
}
/// Reads a WASM module together with its optional `.wasm.sig` and sidecar manifest under a single
/// `CapDir` anchor when `base_dir` is provided, enforcing bounded reads and rejecting symlinks and
/// path escapes.
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub fn read_confined_wasm_bundle(wasm_path: &Path, base_dir: Option<&Path>, max_wasm_bytes: usize, max_sig_bytes: usize, max_manifest_bytes: usize) -> Result<ConfinedWasmBundle, WasmHostError> {
  if let Some(base) = base_dir {
    let anchor = open_dir_nofollow(base).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to open wasm base directory {}: {e}", base.display())))?;
    let rel_wasm = resolve_rel_within_base(wasm_path, base, "module")?;
    let display_wasm = base.join(&rel_wasm);
    let wasm_bytes = read_wasm_in_anchor(&anchor, &rel_wasm, &display_wasm, base, max_wasm_bytes)?;
    let (sig_path, sig_bytes, manifest_path, manifest_bytes) = read_sidecars_in_anchor(&anchor, &rel_wasm, base, max_sig_bytes, max_manifest_bytes)?;
    return Ok(ConfinedWasmBundle { wasm_path: display_wasm, wasm_bytes, sig_path, sig_bytes, manifest_path, manifest_bytes });
  }
  let wasm_bytes = read_regular_file_bounded_io(wasm_path, max_wasm_bytes)?;
  let (sig_path, sig_bytes, manifest_path, manifest_bytes) = read_sidecars_unconfined(wasm_path, max_sig_bytes, max_manifest_bytes)?;
  Ok(ConfinedWasmBundle { wasm_path: wasm_path.to_path_buf(), wasm_bytes, sig_path, sig_bytes, manifest_path, manifest_bytes })
}
/// Checks for a detached `.wasm.sig`, an embedded signature in a sidecar manifest, or a
/// caller-supplied preloaded signature under a single `CapDir` anchor before opening `.wasm`.
///
/// Returns `Ok(None)` without opening or reading `.wasm` when no signature is present, while
/// still enforcing base-directory confinement and symlink rejection on the path and sidecars.
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub fn read_confined_wasm_bundle_if_signed(
  wasm_path: &Path, base_dir: Option<&Path>, max_wasm_bytes: usize, max_sig_bytes: usize, max_manifest_bytes: usize, has_preloaded_sig: bool,
) -> Result<Option<ConfinedWasmBundle>, WasmHostError> {
  if let Some(base) = base_dir {
    let anchor = open_dir_nofollow(base).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to open wasm base directory {}: {e}", base.display())))?;
    let rel_wasm = resolve_rel_within_base(wasm_path, base, "module")?;
    let display_wasm = base.join(&rel_wasm);
    let (sig_path, sig_bytes, manifest_path, manifest_bytes) = read_sidecars_in_anchor(&anchor, &rel_wasm, base, max_sig_bytes, max_manifest_bytes)?;
    if !sidecars_have_signature(sig_bytes.as_deref(), manifest_path.as_deref(), manifest_bytes.as_deref(), has_preloaded_sig)? {
      return Ok(None);
    }
    let wasm_bytes = read_wasm_in_anchor(&anchor, &rel_wasm, &display_wasm, base, max_wasm_bytes)?;
    return Ok(Some(ConfinedWasmBundle { wasm_path: display_wasm, wasm_bytes, sig_path, sig_bytes, manifest_path, manifest_bytes }));
  }
  let (sig_path, sig_bytes, manifest_path, manifest_bytes) = read_sidecars_unconfined(wasm_path, max_sig_bytes, max_manifest_bytes)?;
  if !sidecars_have_signature(sig_bytes.as_deref(), manifest_path.as_deref(), manifest_bytes.as_deref(), has_preloaded_sig)? {
    return Ok(None);
  }
  let wasm_bytes = read_regular_file_bounded_io(wasm_path, max_wasm_bytes)?;
  Ok(Some(ConfinedWasmBundle { wasm_path: wasm_path.to_path_buf(), wasm_bytes, sig_path, sig_bytes, manifest_path, manifest_bytes }))
}
pub fn load_wasm_sidecar_manifest_confined(wasm_path: &Path, base_dir: Option<&Path>, max_bytes: usize) -> Result<Option<(PathBuf, WasmPluginManifest)>, WasmHostError> {
  let raw = if let Some(base) = base_dir {
    let anchor = open_dir_nofollow(base).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to open wasm sidecar base directory {}: {e}", base.display())))?;
    let rel_wasm = resolve_rel_within_base(wasm_path, base, "sidecar")?;
    read_first_sidecar_in_anchor(&anchor, &rel_wasm, base, max_bytes)?
  } else {
    read_first_sidecar_unconfined(wasm_path, max_bytes)?
  };
  raw.map(|(display, bytes)| Ok((display.clone(), decode_and_validate_sidecar(&bytes, &display)?))).transpose()
}
pub fn load_wasm_sidecar_manifest(wasm_path: &Path) -> Result<Option<(PathBuf, WasmPluginManifest)>, WasmHostError> {
  load_wasm_sidecar_manifest_confined(wasm_path, None, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES)
}

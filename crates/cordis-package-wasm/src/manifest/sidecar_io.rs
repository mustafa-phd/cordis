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
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
def_struct! {
  /// Bounded raw bytes read from a WASM artifact and its optional `.wasm.sig` and sidecar manifest
  /// under a single `CapDir` confinement anchor (or leaf-nofollow when unconfined).
  #[derive(Debug, Clone)] pub struct ConfinedWasmBundle {
    pub wasm_path: PathBuf, pub wasm_bytes: Vec<u8>, pub sig_path: Option<PathBuf>, pub sig_bytes: Option<Vec<u8>>, pub manifest_path: Option<PathBuf>, pub manifest_bytes: Option<Vec<u8>>,
  }
}
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
def_struct! {
  /// Bounded raw bytes read from a WASM artifact's optional `.wasm.sig` and sidecar manifest
  /// under a single `CapDir` confinement anchor (or leaf-nofollow when unconfined), without opening
  /// or reading the `.wasm` artifact itself.
  #[derive(Debug, Clone)] pub struct ConfinedWasmSidecars {
    pub wasm_path: PathBuf, pub sig_path: Option<PathBuf>, pub sig_bytes: Option<Vec<u8>>, pub manifest_path: Option<PathBuf>, pub manifest_bytes: Option<Vec<u8>>,
  }
}
enum WasmIoAnchor<'a> {
  Confined { anchor: CapDir, rel_wasm: PathBuf, base: &'a Path },
  Unconfined(&'a Path),
}
impl<'a> WasmIoAnchor<'a> {
  fn open(wasm_path: &'a Path, base_dir: Option<&'a Path>, kind: &str, base_label: &str) -> Result<Self, WasmHostError> {
    let Some(base) = base_dir else {
      return Ok(Self::Unconfined(wasm_path));
    };
    let anchor = open_dir_nofollow(base).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to open {base_label} {}: {e}", base.display())))?;
    let raw_rel = if !wasm_path.is_absolute() {
      wasm_path
    } else {
      wasm_path.strip_prefix(base).map_err(|_| WasmHostError::CapabilityDenied(format!("wasm {kind} path {} escapes base directory {}", wasm_path.display(), base.display())))?
    };
    let rel_wasm = crate::normalize_confined_rel(raw_rel, wasm_path, base, kind, "base directory")?;
    Ok(Self::Confined { anchor, rel_wasm, base })
  }
  fn target_path(&self) -> &Path {
    match self {
      Self::Confined { rel_wasm, .. } => rel_wasm,
      Self::Unconfined(p) => p,
    }
  }
  fn display_for(&self, rel_or_abs: &Path) -> PathBuf {
    match self {
      Self::Confined { base, .. } => base.join(rel_or_abs),
      Self::Unconfined(_) => rel_or_abs.to_path_buf(),
    }
  }
  fn read_file(&self, target: &Path, max_bytes: usize, kind: &str) -> Result<(PathBuf, Vec<u8>), WasmHostError> {
    let display = self.display_for(target);
    let res = match self {
      Self::Confined { anchor, base, .. } => read_regular_file_relative_bounded_io(anchor, target, &display, max_bytes).map_err(|err| match err {
        WasmHostError::Io { source, .. } if is_symlink_io_error(&source, anchor, target) => {
          WasmHostError::CapabilityDenied(format!("symlink rejected for wasm {kind} {} within base directory {}: {source}", display.display(), base.display()))
        }
        other => other,
      }),
      Self::Unconfined(_) => read_regular_file_bounded_io(target, max_bytes),
    };
    res.map(|bytes| (display, bytes))
  }
  fn read_optional_file(&self, cand: &Path, max_bytes: usize, kind: &str) -> Result<Option<(PathBuf, Vec<u8>)>, WasmHostError> {
    match self.read_file(cand, max_bytes, kind) {
      Ok(found) => Ok(Some(found)),
      Err(WasmHostError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(None),
      Err(other) => Err(other),
    }
  }
  fn read_first_sidecar(&self, max_bytes: usize) -> Result<Option<(PathBuf, Vec<u8>)>, WasmHostError> {
    let (direct, alt) = sidecar_candidates(self.target_path());
    for cand in std::iter::once(direct).chain(alt) {
      match self.read_optional_file(&cand, max_bytes, "sidecar manifest") {
        Ok(Some(found)) => return Ok(Some(found)),
        Ok(None) => continue,
        Err(WasmHostError::Io { path, source }) => return Err(inv(format!("failed to read wasm sidecar manifest {}: {source}", path.display()))),
        Err(other) => return Err(other),
      }
    }
    Ok(None)
  }
  #[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
  fn read_sidecars_struct(&self, max_sig_bytes: usize, max_manifest_bytes: usize) -> Result<ConfinedWasmSidecars, WasmHostError> {
    let sig_cand = crate::signature::wasm_signature_sidecar_path(self.target_path());
    let (sig_path, sig_bytes) = self.read_optional_file(&sig_cand, max_sig_bytes, "signature")?.unzip();
    let (manifest_path, manifest_bytes) = self.read_first_sidecar(max_manifest_bytes)?.unzip();
    Ok(ConfinedWasmSidecars { wasm_path: self.display_for(self.target_path()), sig_path, sig_bytes, manifest_path, manifest_bytes })
  }
  #[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
  fn into_bundle(self, sidecars: ConfinedWasmSidecars, wasm_bytes: Vec<u8>) -> ConfinedWasmBundle {
    ConfinedWasmBundle {
      wasm_path: sidecars.wasm_path,
      wasm_bytes,
      sig_path: sidecars.sig_path,
      sig_bytes: sidecars.sig_bytes,
      manifest_path: sidecars.manifest_path,
      manifest_bytes: sidecars.manifest_bytes,
    }
  }
}
/// Reads optional `.wasm.sig` and sidecar manifest bytes for `wasm_path` under a single `CapDir`
/// anchor when `base_dir` is provided (or leaf-nofollow when unconfined), without opening or
/// reading the `.wasm` artifact itself.
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub fn read_confined_wasm_sidecars(wasm_path: &Path, base_dir: Option<&Path>, max_sig_bytes: usize, max_manifest_bytes: usize) -> Result<ConfinedWasmSidecars, WasmHostError> {
  WasmIoAnchor::open(wasm_path, base_dir, "module", "wasm base directory")?.read_sidecars_struct(max_sig_bytes, max_manifest_bytes)
}
/// Reads a WASM module together with its optional `.wasm.sig` and sidecar manifest under a single
/// `CapDir` anchor when `base_dir` is provided, enforcing bounded reads and rejecting symlinks and
/// path escapes.
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub fn read_confined_wasm_bundle(wasm_path: &Path, base_dir: Option<&Path>, max_wasm_bytes: usize, max_sig_bytes: usize, max_manifest_bytes: usize) -> Result<ConfinedWasmBundle, WasmHostError> {
  let io = WasmIoAnchor::open(wasm_path, base_dir, "module", "wasm base directory")?;
  let (_, wasm_bytes) = io.read_file(io.target_path(), max_wasm_bytes, "module")?;
  let sidecars = io.read_sidecars_struct(max_sig_bytes, max_manifest_bytes)?;
  Ok(io.into_bundle(sidecars, wasm_bytes))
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
  let io = WasmIoAnchor::open(wasm_path, base_dir, "module", "wasm base directory")?;
  let sidecars = io.read_sidecars_struct(max_sig_bytes, max_manifest_bytes)?;
  let has_sig = has_preloaded_sig
    || sidecars.sig_bytes.is_some()
    || match (&sidecars.manifest_path, &sidecars.manifest_bytes) {
      (Some(path), Some(bytes)) => decode_and_validate_sidecar(bytes, path)?.signature.is_some(),
      _ => false,
    };
  bail_if!(!has_sig, Ok(None));
  let (_, wasm_bytes) = io.read_file(io.target_path(), max_wasm_bytes, "module")?;
  Ok(Some(io.into_bundle(sidecars, wasm_bytes)))
}
pub fn load_wasm_sidecar_manifest_confined(wasm_path: &Path, base_dir: Option<&Path>, max_bytes: usize) -> Result<Option<(PathBuf, WasmPluginManifest)>, WasmHostError> {
  let io = WasmIoAnchor::open(wasm_path, base_dir, "sidecar", "wasm sidecar base directory")?;
  io.read_first_sidecar(max_bytes)?.map(|(display, bytes)| Ok((display.clone(), decode_and_validate_sidecar(&bytes, &display)?))).transpose()
}
methods! { pub fn load_wasm_sidecar_manifest(wasm_path: &Path) -> Result<Option<(PathBuf, WasmPluginManifest)>, WasmHostError> => load_wasm_sidecar_manifest_confined(wasm_path, None, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES); }
